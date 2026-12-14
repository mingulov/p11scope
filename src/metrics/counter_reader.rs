//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private native counter acquisition; no public selector or reader activation.

use super::counter_collector::{
    CounterCell, CounterField, CounterGaps, CounterHealth, CounterIssue, CounterLimits,
    CounterRead, CounterRow, ReadReservation, ReadStage, ReadWindow,
};
use super::{KernelControl, KernelEvidence, saturating_total};
use crate::attach::Session;
use crate::plan::{AttachPlan, Slot};
use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, SemanticResourceReserver};
use aya::maps::{Array, Map, MapData, MapType, PerCpuArray, PerCpuHashMap};
use p11scope_ebpf_common::{
    CallStart, CountStats, CounterMode, EVIDENCE_ABI_REFUSALS, EVIDENCE_CELLS,
    EVIDENCE_CGROUP_SCOPE_FAILURES, EVIDENCE_RING_LOSS, EVIDENCE_RV_UPDATE_FAILURES,
    EVIDENCE_SEMANTIC_CAPTURE_FAILURES, EVIDENCE_START_INSERT_FAILURES,
    EVIDENCE_TEMPLATE_TAIL_FAILURES, EVIDENCE_UNMATCHED_RETURNS, EVIDENCE_UNREGISTERED_MECHANISMS,
    IMAGE_IDENTITY_TICKET_LIMIT, ImageIdentityControl, RootAffiliationControl, RvKey, SlotStats,
    StartKey, ThreadOwnerControl, TimestampStats,
};
use std::mem::size_of;
use std::num::NonZeroU64;

// These are the actual unselected artifact bounds, independent of the 8192
// planning ceiling or any Detailed SMALL/WIDE configuration.
const NATIVE_SLOTS: usize = 512;
const NATIVE_RVS: usize = 4096;
const NATIVE_STARTS: u32 = 16384;

/// The exact check behind a [`ReadStage::Shape`]. One variant per refusal
/// origin, so diagnostics name the failing gate; the public refusal token
/// stays undifferentiated. The shared map-shape helper takes the caller's
/// variant, so each checked map keeps its own cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReaderShapeCause {
    BankInnerShape,
    BindingAbsent,
    CookieMapMissing,
    CookieShape,
    CookieView,
    CpuCountMismatch,
    CpuCountUnavailable,
    DuplicateTargets,
    EvidenceMapMissing,
    EvidenceShape,
    EvidenceView,
    FaultShape,
    HealthMapMissing,
    HealthShape,
    HealthView,
    OwnerMapMissing,
    OwnerShape,
    OwnerView,
    PlanLimitsMismatch,
    PublishedIndexDuplicate,
    PublishedIndexMissing,
    RootMapMissing,
    RootShape,
    RootView,
    RvKeysOverflow,
    RvMapMissing,
    RvShape,
    RvView,
    SnapshotModeMismatch,
    StartsMapMissing,
    StartsShape,
    StatsMapMissing,
    StatsShape,
    StatsViewCounts,
    StatsViewLatency,
    StatsViewTimestamps,
}

impl ReaderShapeCause {
    pub(super) const ALL: [Self; 36] = [
        Self::BankInnerShape,
        Self::BindingAbsent,
        Self::CookieMapMissing,
        Self::CookieShape,
        Self::CookieView,
        Self::CpuCountMismatch,
        Self::CpuCountUnavailable,
        Self::DuplicateTargets,
        Self::EvidenceMapMissing,
        Self::EvidenceShape,
        Self::EvidenceView,
        Self::FaultShape,
        Self::HealthMapMissing,
        Self::HealthShape,
        Self::HealthView,
        Self::OwnerMapMissing,
        Self::OwnerShape,
        Self::OwnerView,
        Self::PlanLimitsMismatch,
        Self::PublishedIndexDuplicate,
        Self::PublishedIndexMissing,
        Self::RootMapMissing,
        Self::RootShape,
        Self::RootView,
        Self::RvKeysOverflow,
        Self::RvMapMissing,
        Self::RvShape,
        Self::RvView,
        Self::SnapshotModeMismatch,
        Self::StartsMapMissing,
        Self::StartsShape,
        Self::StatsMapMissing,
        Self::StatsShape,
        Self::StatsViewCounts,
        Self::StatsViewLatency,
        Self::StatsViewTimestamps,
    ];
}

/// Real Session identity only. A legacy Detailed/Inventory Session lacks the
/// required counter health/shape and refuses; this adds no counter loader.
#[allow(dead_code)] // Staged Session bridge; no counter loader/selector is active.
pub(super) fn read(
    session: &Session,
    plan: &AttachPlan,
    mode: CounterMode,
    limits: CounterLimits,
    reserve: &SemanticResourceReserver,
) -> Result<CounterRead, ReadStage> {
    let source = NativeSource::new(|name| session.ebpf.map(name), mode)?;
    acquire(
        &source,
        session.counter_collection_generation(),
        plan,
        limits,
        reserve,
    )
}

/// Private bank bridge for every prepared counter mode. The view shares the
/// original map handles and leases; creating a scrape opens no inner-map FD
/// or new cursor.
#[allow(dead_code)] // Private validated bank bridge; no public/runtime reader activation.
pub(super) fn read_banked(
    session: &Session,
    plan: &AttachPlan,
    objects: &crate::discovery::identity::PinnedObjects,
    limits: CounterLimits,
    reserve: &SemanticResourceReserver,
) -> Result<CounterRead, ReadStage> {
    let binding = session
        .counter_reader_binding()
        .map_err(bank_read_stage)?
        .ok_or(ReadStage::Shape(ReaderShapeCause::BindingAbsent))?;
    read_bound(binding, plan, objects, limits, reserve)
}

fn bank_read_stage(failure: crate::attach::counter_banks::BankRefusal) -> ReadStage {
    use crate::attach::counter_banks::BankRefusal;
    match failure {
        BankRefusal::Quarantined => ReadStage::BankQuarantined,
        _ => ReadStage::BankRouting,
    }
}

/// Acquires fresh rows from the exact prepared native owner. Limits and
/// reservation remain explicit inputs owned by the capture/admission caller.
pub(super) fn read_bound(
    binding: crate::attach::counter_banks::CounterReaderBinding<'_>,
    plan: &AttachPlan,
    objects: &crate::discovery::identity::PinnedObjects,
    limits: CounterLimits,
    reserve: &SemanticResourceReserver,
) -> Result<CounterRead, ReadStage> {
    let session = binding.session();
    let view = session
        .counter_bank_view(plan, objects, reserve)
        .map_err(bank_read_stage)?;
    // Bank objects carry the legacy 24-byte aggregate template in every
    // mode; only the bank cells vary. The read mode still comes from the
    // prepared binding.
    let native = NativeSource::with_bounds(
        |name| session.ebpf.map(name),
        binding.mode(),
        CounterMode::Counts,
        binding.rv_keys(),
        binding.start_rows(),
        Some(binding.possible_cpus()),
    )?;
    let fault = session
        .ebpf
        .map("COUNTER_BANK_FAULT")
        .ok_or(ReadStage::Health)?;
    shape(
        fault,
        MapType::PerCpuArray,
        4,
        8,
        1,
        ReaderShapeCause::FaultShape,
    )?;
    let source = BankedSource {
        native,
        view: &view,
        ebpf: &session.ebpf,
        fault: PerCpuArray::try_from(fault).map_err(|_| ReadStage::Health)?,
        plan,
        objects,
    };
    acquire(&source, binding.generation(), plan, limits, reserve)
}

/// Only I/O is replaceable: acquisition ordering, limits, precharge and checked
/// folds are shared with the native adapter. No method clears/writes a map.
trait CounterSource {
    fn mode(&self) -> CounterMode;
    fn possible_cpus(&self) -> usize;
    fn published_snapshot(
        &self,
    ) -> Option<&crate::attach::counter_banks::CounterPublishedSnapshot> {
        None
    }
    fn routing(&self) -> Result<Option<CounterIssue>, ReadStage> {
        Ok(None)
    }
    fn rv_exhausted(&self) -> Result<bool, ReadStage> {
        Ok(false)
    }
    fn rv_keys(&self) -> impl Iterator<Item = Result<RvKey, ReadStage>> + '_;
    fn rv_total(&self, key: &RvKey) -> Result<Result<u64, CounterIssue>, ReadStage>;
    fn fold_row(
        &self,
        slot: &Slot,
        rvs: &[(RvKey, u64)],
        limits: CounterLimits,
    ) -> Result<Result<CounterRow, CounterIssue>, ReadStage>;
    fn health(&self) -> Result<CounterHealth, ReadStage>;
    fn kernel(&self) -> Result<KernelEvidence, ReadStage>;
    fn now(&self) -> Option<u64>;
}

fn transient_bytes(mode: CounterMode, cpus: usize, rv_keys: usize) -> Option<usize> {
    // Aya allocates an aligned raw per-CPU buffer, then grows a Vec from zero
    // before boxing it. For these <=1024B values Rust's minimum capacity is 4;
    // count raw+old/new typed requests and boxing overlap conservatively.
    // RV staging is reserved exactly; unstable sorting has no heap scratch.
    let value = usize::try_from(mode.stats_bytes())
        .ok()?
        .checked_next_multiple_of(8)?;
    let capacity = cpus.checked_next_power_of_two()?.max(4);
    let cells = cpus.checked_mul(2)?.checked_add(capacity.checked_mul(2)?)?;
    value
        .checked_mul(cells)?
        .checked_add(rv_keys.checked_mul(size_of::<(RvKey, u64)>())?)?
        .checked_add(5 * OWNED_ALLOCATION_PADDING)
}

/// Zero placeholder for a slot whose bank cell could not be folded. All
/// counts are unknown (named by `failed_slots`), and the slot's RVs are
/// dropped like the legacy zero-with-gap path, so the row vector stays
/// slot-aligned and later exact reads telescope from zero. Infallible in
/// context: any visited slot proves `limits.rows >= 1`, no RV keys are
/// folded, and zero adds cannot overflow or saturate.
fn zero_row(
    slot: &Slot,
    mode: CounterMode,
    limits: CounterLimits,
) -> Result<CounterRow, CounterIssue> {
    let rvs = std::iter::empty::<(RvKey, u64)>();
    match mode {
        CounterMode::Counts => {
            let zero = CountStats::default();
            CounterRow::fold(slot, mode, [CounterCell::Counts(&zero)], rvs, limits)
        }
        CounterMode::Timestamps => {
            let zero = TimestampStats::default();
            CounterRow::fold(slot, mode, [CounterCell::Timestamps(&zero)], rvs, limits)
        }
        CounterMode::Latency => {
            let zero = SlotStats::ZERO;
            CounterRow::fold(slot, mode, [CounterCell::Latency(&zero)], rvs, limits)
        }
    }
}

fn acquire(
    source: &impl CounterSource,
    generation: NonZeroU64,
    plan: &AttachPlan,
    limits: CounterLimits,
    reserve: &SemanticResourceReserver,
) -> Result<CounterRead, ReadStage> {
    let started = source.now();
    let published = source.published_snapshot(); // Borrow once; never clone a view or its lease.
    let (logical_slots, rv_limit, row_count) = match published {
        Some(snapshot) => {
            if source.mode() != snapshot.mode()
                || source.possible_cpus() != snapshot.possible_cpus()
            {
                return Err(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch));
            }
            snapshot.validate_plan(plan).map_err(bank_read_stage)?;
            (
                snapshot.logical_slots(),
                snapshot.rv_keys(),
                snapshot.original_indices().len(),
            )
        }
        None => (NATIVE_SLOTS, NATIVE_RVS, plan.slots.len()),
    };
    if limits.rows > logical_slots
        || limits.rv_keys > rv_limit
        || row_count > limits.rows
        || plan.slots.len() > logical_slots
        || source.possible_cpus() == 0
        || plan
            .slots
            .iter()
            .enumerate()
            .any(|(index, slot)| slot.index as usize != index)
    {
        return Err(ReadStage::Shape(ReaderShapeCause::PlanLimitsMismatch));
    }
    let transient = transient_bytes(source.mode(), source.possible_cpus(), limits.rv_keys)
        .and_then(|n| n.checked_add(logical_slots))
        .and_then(|n| n.checked_add(row_count.checked_mul(size_of::<crate::plan::AttachKey>())?))
        .and_then(|n| n.checked_add(2 * OWNED_ALLOCATION_PADDING))
        .ok_or(ReadStage::Budget)?;
    let _transient = reserve.reserve(transient).map_err(|_| ReadStage::Budget)?;
    let storage = ReadReservation::reserve(row_count, limits.rv_keys, reserve)?;
    let mut membership = vec![0u8; logical_slots];
    let mut targets = Vec::with_capacity(row_count);
    if let Some(snapshot) = published {
        for &index in snapshot.original_indices() {
            let slot = plan
                .slots
                .get(index as usize)
                .ok_or(ReadStage::Shape(ReaderShapeCause::PublishedIndexMissing))?;
            if membership[index as usize] != 0 {
                return Err(ReadStage::Shape(ReaderShapeCause::PublishedIndexDuplicate));
            }
            membership[index as usize] = 1;
            targets.push(crate::plan::AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            });
        }
    } else {
        for slot in &plan.slots {
            membership[slot.index as usize] = 1;
            targets.push(crate::plan::AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            });
        }
    }
    targets.sort_unstable();
    if targets.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ReadStage::Shape(ReaderShapeCause::DuplicateTargets));
    }

    let mut rvs = Vec::with_capacity(limits.rv_keys);
    let mut gaps = CounterGaps::default();
    let mut issue = source.routing()?;
    // Do not use Aya's combined MapIter: it can internally skip missing keys
    // without exposing an iteration bound. Each key and lookup is explicit.
    if issue.is_none() {
        for key in source.rv_keys().take(limits.rv_keys + 1) {
            let key = key?;
            if rvs.len() == limits.rv_keys {
                issue = Some(CounterIssue::Limits);
                break;
            }
            if key._pad != 0 || membership.get(key.slot as usize) != Some(&1) {
                issue = Some(CounterIssue::Topology);
                break;
            }
            match source.rv_total(&key)? {
                Ok(total) => rvs.push((key, total)),
                Err(failure) => {
                    issue = Some(failure);
                    break;
                }
            }
        }
    }
    rvs.sort_unstable_by_key(|(key, _)| (key.slot, key.rv));
    if issue.is_none()
        && rvs
            .windows(2)
            .any(|pair| (pair[0].0.slot, pair[0].0.rv) == (pair[1].0.slot, pair[1].0.rv))
    {
        issue = Some(CounterIssue::Topology);
    }
    let rows = if let Some(issue) = issue {
        Err(issue)
    } else {
        let mut rows = Vec::with_capacity(row_count);
        let mut start = 0;
        // One dense original-index scan plus one advancing RV cursor. Holes
        // cannot create rows or accept RVs, and published inactivity is kept.
        // One bank's unreadable cell gaps only its slots; the readable banks
        // stay exact with a named gap count instead of voiding every bank.
        for slot in plan
            .slots
            .iter()
            .filter(|slot| membership[slot.index as usize] != 0)
        {
            let mut end = start;
            while end < rvs.len() && rvs[end].0.slot == slot.index {
                end += 1;
            }
            match source.fold_row(slot, &rvs[start..end], limits) {
                Ok(Ok(row)) => rows.push(row),
                Ok(Err(_)) | Err(_) => {
                    gaps.failed_slots = gaps.failed_slots.saturating_add(1);
                    // Keep row identity stable across the gap: a zero
                    // placeholder (unknown, named by failed_slots) so a
                    // first-read or generation-change gap still installs
                    // a slot-aligned baseline that later exact reads
                    // telescope against, instead of latching Topology.
                    rows.push(
                        zero_row(slot, source.mode(), limits)
                            .expect("zero fold within validated limits"),
                    );
                }
            }
            start = end;
        }
        Ok(rows)
    };
    // Required health is additional to START/RV/owner evidence. A health or
    // kernel read failure degrades the evidence with a named gap instead of
    // voiding the rows already folded.
    let health = match source.health() {
        Ok(health) => health,
        Err(_) => {
            gaps.health_failed = true;
            CounterHealth::default()
        }
    };
    let kernel = match source.kernel() {
        Ok(kernel) => kernel,
        Err(_) => {
            gaps.kernel_failed = true;
            KernelEvidence {
                unknown_cells: super::LEGACY_UNKNOWN_RING_LOSS
                    | super::LEGACY_UNKNOWN_START_INSERT
                    | super::LEGACY_UNKNOWN_UNMATCHED_RETURNS
                    | super::LEGACY_UNKNOWN_RV_UPDATES
                    | super::LEGACY_UNKNOWN_CGROUP_SCOPE
                    | super::LEGACY_UNKNOWN_SEMANTIC_CAPTURE
                    | super::LEGACY_UNKNOWN_TEMPLATE_TAIL
                    | super::LEGACY_UNKNOWN_UNREGISTERED_MECHANISMS
                    | super::LEGACY_UNKNOWN_ABI_REFUSALS
                    | super::LEGACY_UNKNOWN_OWNER
                    | super::LEGACY_UNKNOWN_COOKIE
                    | super::LEGACY_UNKNOWN_ROOT,
                ..KernelEvidence::default()
            }
        }
    };
    let rows = source.routing()?.map_or(rows, Err);
    // An RV-only fault is not a routing failure: the endpoint counts stay
    // exact while the RV table is a lower bound, published as such.
    let rv_lower_bound = source.rv_exhausted()?;
    let window = ReadWindow::new(started, source.now());
    let mut read = CounterRead::new(
        generation,
        source.mode(),
        window,
        rows,
        health,
        kernel,
        storage,
    )?;
    read.set_gaps(gaps);
    read.set_rv_lower_bound(rv_lower_bound);
    Ok(read)
}

enum NativeStats<'a> {
    Counts(PerCpuArray<&'a MapData, CountStats>),
    Timestamps(PerCpuArray<&'a MapData, TimestampStats>),
    Latency(PerCpuArray<&'a MapData, SlotStats>),
}

struct NativeSource<'a> {
    mode: CounterMode,
    cpus: usize,
    stats: NativeStats<'a>,
    rvs: PerCpuHashMap<&'a MapData, RvKey, u64>,
    health: PerCpuArray<&'a MapData, u64>,
    evidence: PerCpuArray<&'a MapData, u64>,
    owner: Array<&'a MapData, ThreadOwnerControl>,
    cookie: Array<&'a MapData, ImageIdentityControl>,
    root: Array<&'a MapData, RootAffiliationControl>,
}

struct BankedSource<'a> {
    native: NativeSource<'a>,
    view: &'a crate::attach::counter_banks::CounterBankView,
    ebpf: &'a aya::Ebpf,
    fault: PerCpuArray<&'a MapData, u64>,
    plan: &'a AttachPlan,
    objects: &'a crate::discovery::identity::PinnedObjects,
}

/// The single bank-fault policy: which sticky `COUNTER_BANK_FAULT` bits
/// fail a read. A quarantined or misrouted bank fails outright. On a
/// healthy route only the route bit or an unknown bit fails: the RV bit
/// is an RV-table lower bound (reported via `rv_exhausted` while the
/// endpoint counts stay exact), and the retired start/scope bits are
/// ignored (the bridges count those losses per item instead of latching
/// them). Production and scripted sources both call this; no second
/// policy copy may decide routing.
pub(super) fn bank_fault_issue(
    status: crate::attach::counter_banks::BankReadStatus,
    bits: u64,
) -> Option<CounterIssue> {
    use crate::attach::counter_banks::{
        BANK_ROUTE_FAULT, BANK_RV_FAULT, BANK_SCOPE_FAULT, BANK_START_FAULT, BankReadStatus,
    };
    match status {
        BankReadStatus::Quarantined => Some(CounterIssue::BankQuarantined),
        BankReadStatus::Routing => Some(CounterIssue::BankRouting),
        BankReadStatus::Healthy => {
            // Bit 1 (`BANK_START_FAULT`) is retired like bit 3: the bank
            // programs never set either — a START refusal or a scope loss
            // counts per-item evidence instead — so the reader ignores
            // both like the RV-only bit.
            let ignored = BANK_RV_FAULT | BANK_START_FAULT | BANK_SCOPE_FAULT;
            if bits & BANK_ROUTE_FAULT != 0 || bits & !ignored != 0 {
                Some(CounterIssue::BankRouting)
            } else {
                None
            }
        }
    }
}

impl CounterSource for BankedSource<'_> {
    fn mode(&self) -> CounterMode {
        self.native.mode
    }
    fn possible_cpus(&self) -> usize {
        self.native.cpus
    }
    fn published_snapshot(
        &self,
    ) -> Option<&crate::attach::counter_banks::CounterPublishedSnapshot> {
        Some(self.view.snapshot())
    }
    fn routing(&self) -> Result<Option<CounterIssue>, ReadStage> {
        let status = self
            .view
            .routing(self.ebpf, self.plan, self.objects)
            .map_err(|_| ReadStage::BankRouting)?;
        // This additional sticky native map is always sampled, independently
        // of ordinary counter health and all KernelEvidence/control cells.
        let values = self.fault.get(&0, 0).map_err(|_| ReadStage::Health)?;
        self.native.cpu_count(values.len(), ReadStage::Health)?;
        let bits = values.iter().fold(0u64, |bits, &value| bits | value);
        Ok(bank_fault_issue(status, bits))
    }
    fn rv_exhausted(&self) -> Result<bool, ReadStage> {
        use crate::attach::counter_banks::BANK_RV_FAULT;
        let values = self.fault.get(&0, 0).map_err(|_| ReadStage::Health)?;
        self.native.cpu_count(values.len(), ReadStage::Health)?;
        Ok(values.iter().fold(0u64, |bits, &value| bits | value) & BANK_RV_FAULT != 0)
    }
    fn rv_keys(&self) -> impl Iterator<Item = Result<RvKey, ReadStage>> + '_ {
        self.native.rv_keys()
    }
    fn rv_total(&self, key: &RvKey) -> Result<Result<u64, CounterIssue>, ReadStage> {
        self.native.rv_total(key)
    }
    fn fold_row(
        &self,
        slot: &Slot,
        rvs: &[(RvKey, u64)],
        limits: CounterLimits,
    ) -> Result<Result<CounterRow, CounterIssue>, ReadStage> {
        let (map, cell) = self.view.bank_cell(slot.index).ok_or(ReadStage::Stats)?;
        let cells = if self.view.snapshot().logical_slots() == 8192 {
            512
        } else {
            1
        };
        // The original logical slot selects its retained bank and cell;
        // RV and START identities retain that original slot and full64 RV.
        // The cell width comes from the prepared mode, matching the bank.
        let mode = self.mode();
        shape(
            map,
            MapType::PerCpuArray,
            4,
            mode.stats_bytes() as usize,
            cells,
            ReaderShapeCause::BankInnerShape,
        )?;
        let rvs = || rvs.iter().copied();
        Ok(match mode {
            CounterMode::Counts => {
                let stats: PerCpuArray<_, CountStats> =
                    PerCpuArray::try_from(map).map_err(|_| ReadStage::Stats)?;
                let values = stats.get(&cell, 0).map_err(|_| ReadStage::Stats)?;
                self.native.cpu_count(values.len(), ReadStage::Stats)?;
                CounterRow::fold(
                    slot,
                    mode,
                    values.iter().map(CounterCell::Counts),
                    rvs(),
                    limits,
                )
            }
            CounterMode::Timestamps => {
                let stats: PerCpuArray<_, TimestampStats> =
                    PerCpuArray::try_from(map).map_err(|_| ReadStage::Stats)?;
                let values = stats.get(&cell, 0).map_err(|_| ReadStage::Stats)?;
                self.native.cpu_count(values.len(), ReadStage::Stats)?;
                CounterRow::fold(
                    slot,
                    mode,
                    values.iter().map(CounterCell::Timestamps),
                    rvs(),
                    limits,
                )
            }
            CounterMode::Latency => {
                let stats: PerCpuArray<_, SlotStats> =
                    PerCpuArray::try_from(map).map_err(|_| ReadStage::Stats)?;
                let values = stats.get(&cell, 0).map_err(|_| ReadStage::Stats)?;
                self.native.cpu_count(values.len(), ReadStage::Stats)?;
                CounterRow::fold(
                    slot,
                    mode,
                    values.iter().map(CounterCell::Latency),
                    rvs(),
                    limits,
                )
            }
        })
    }
    fn health(&self) -> Result<CounterHealth, ReadStage> {
        self.native.health()
    }
    fn kernel(&self) -> Result<KernelEvidence, ReadStage> {
        self.native.kernel()
    }
    fn now(&self) -> Option<u64> {
        self.native.now()
    }
}

fn shape(
    map: &Map,
    kind: MapType,
    key: usize,
    value: usize,
    capacity: u32,
    cause: ReaderShapeCause,
) -> Result<(), ReadStage> {
    let data = match map {
        Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data)
        | Map::Array(data)
        | Map::HashMap(data) => data,
        _ => return Err(ReadStage::Shape(cause)),
    };
    let info = data.info().map_err(|_| ReadStage::Shape(cause))?;
    if info.map_type().map_err(|_| ReadStage::Shape(cause))? != kind
        || info.key_size() as usize != key
        || info.value_size() as usize != value
        || info.max_entries() != capacity
        || info.map_flags() != 0
    {
        return Err(ReadStage::Shape(cause));
    }
    Ok(())
}

/// Selects the stats template for the typed stats view. Bank objects carry
/// the legacy 24-byte aggregate in every mode; only the bank cells vary with
/// the read mode, so the view follows the aggregate template, never the mode.
fn stats_view_shape(_mode: CounterMode, stats_shape: CounterMode) -> CounterMode {
    stats_shape
}

impl<'a> NativeSource<'a> {
    fn new(lookup: impl Fn(&str) -> Option<&'a Map>, mode: CounterMode) -> Result<Self, ReadStage> {
        // Fixed native artifacts carry a per-mode STATS template.
        Self::with_bounds(lookup, mode, mode, NATIVE_RVS, NATIVE_STARTS, None)
    }

    fn with_bounds(
        lookup: impl Fn(&str) -> Option<&'a Map>,
        mode: CounterMode,
        stats_shape: CounterMode,
        rv_keys: usize,
        start_rows: u32,
        expected_cpus: Option<usize>,
    ) -> Result<Self, ReadStage> {
        let stats = lookup("STATS").ok_or(ReadStage::Shape(ReaderShapeCause::StatsMapMissing))?;
        let rvs = lookup("RV_COUNTS").ok_or(ReadStage::Shape(ReaderShapeCause::RvMapMissing))?;
        let starts = lookup("START").ok_or(ReadStage::Shape(ReaderShapeCause::StartsMapMissing))?;
        let health =
            lookup("COUNTER_HEALTH").ok_or(ReadStage::Shape(ReaderShapeCause::HealthMapMissing))?;
        let evidence =
            lookup("EVIDENCE").ok_or(ReadStage::Shape(ReaderShapeCause::EvidenceMapMissing))?;
        let owner =
            lookup("OWNER_CTL").ok_or(ReadStage::Shape(ReaderShapeCause::OwnerMapMissing))?;
        let cookie =
            lookup("COOKIE_CTL").ok_or(ReadStage::Shape(ReaderShapeCause::CookieMapMissing))?;
        let root = lookup("ROOT_CTL").ok_or(ReadStage::Shape(ReaderShapeCause::RootMapMissing))?;
        shape(
            stats,
            MapType::PerCpuArray,
            4,
            stats_shape.stats_bytes() as usize,
            NATIVE_SLOTS as u32,
            ReaderShapeCause::StatsShape,
        )?;
        shape(
            rvs,
            MapType::PerCpuHash,
            size_of::<RvKey>(),
            8,
            u32::try_from(rv_keys)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::RvKeysOverflow))?,
            ReaderShapeCause::RvShape,
        )?;
        shape(
            starts,
            MapType::Hash,
            size_of::<StartKey>(),
            size_of::<CallStart>(),
            start_rows,
            ReaderShapeCause::StartsShape,
        )?;
        shape(
            health,
            MapType::PerCpuArray,
            4,
            8,
            2,
            ReaderShapeCause::HealthShape,
        )?;
        shape(
            evidence,
            MapType::PerCpuArray,
            4,
            8,
            EVIDENCE_CELLS,
            ReaderShapeCause::EvidenceShape,
        )?;
        shape(
            owner,
            MapType::Array,
            4,
            size_of::<ThreadOwnerControl>(),
            1,
            ReaderShapeCause::OwnerShape,
        )?;
        shape(
            cookie,
            MapType::Array,
            4,
            size_of::<ImageIdentityControl>(),
            1,
            ReaderShapeCause::CookieShape,
        )?;
        shape(
            root,
            MapType::Array,
            4,
            size_of::<RootAffiliationControl>(),
            1,
            ReaderShapeCause::RootShape,
        )?;
        let cpus = aya::util::nr_cpus()
            .map_err(|_| ReadStage::Shape(ReaderShapeCause::CpuCountUnavailable))?;
        if cpus == 0 || expected_cpus.is_some_and(|expected| expected != cpus) {
            return Err(ReadStage::Shape(ReaderShapeCause::CpuCountMismatch));
        }
        Ok(Self {
            mode,
            cpus,
            stats: match stats_view_shape(mode, stats_shape) {
                CounterMode::Counts => NativeStats::Counts(
                    PerCpuArray::try_from(stats)
                        .map_err(|_| ReadStage::Shape(ReaderShapeCause::StatsViewCounts))?,
                ),
                CounterMode::Timestamps => NativeStats::Timestamps(
                    PerCpuArray::try_from(stats)
                        .map_err(|_| ReadStage::Shape(ReaderShapeCause::StatsViewTimestamps))?,
                ),
                CounterMode::Latency => NativeStats::Latency(
                    PerCpuArray::try_from(stats)
                        .map_err(|_| ReadStage::Shape(ReaderShapeCause::StatsViewLatency))?,
                ),
            },
            rvs: PerCpuHashMap::try_from(rvs)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::RvView))?,
            health: PerCpuArray::try_from(health)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::HealthView))?,
            evidence: PerCpuArray::try_from(evidence)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::EvidenceView))?,
            owner: Array::try_from(owner)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::OwnerView))?,
            cookie: Array::try_from(cookie)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::CookieView))?,
            root: Array::try_from(root)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::RootView))?,
        })
    }

    fn cpu_count(&self, count: usize, stage: ReadStage) -> Result<(), ReadStage> {
        if count == self.cpus {
            Ok(())
        } else {
            Err(stage)
        }
    }
}

impl CounterSource for NativeSource<'_> {
    fn mode(&self) -> CounterMode {
        self.mode
    }
    fn possible_cpus(&self) -> usize {
        self.cpus
    }
    fn rv_keys(&self) -> impl Iterator<Item = Result<RvKey, ReadStage>> + '_ {
        self.rvs.keys().map(|key| key.map_err(|_| ReadStage::Rvs))
    }
    fn rv_total(&self, key: &RvKey) -> Result<Result<u64, CounterIssue>, ReadStage> {
        let values = self.rvs.get(key, 0).map_err(|_| ReadStage::Rvs)?;
        self.cpu_count(values.len(), ReadStage::Rvs)?;
        Ok(values.iter().try_fold(0u64, |total, &value| {
            total
                .checked_add(value)
                .ok_or(CounterIssue::FoldOverflow(CounterField::Rv(key.rv)))
        }))
    }
    fn fold_row(
        &self,
        slot: &Slot,
        rvs: &[(RvKey, u64)],
        limits: CounterLimits,
    ) -> Result<Result<CounterRow, CounterIssue>, ReadStage> {
        let rvs = || rvs.iter().copied();
        Ok(match &self.stats {
            NativeStats::Counts(stats) => {
                let values = stats.get(&slot.index, 0).map_err(|_| ReadStage::Stats)?;
                self.cpu_count(values.len(), ReadStage::Stats)?;
                CounterRow::fold(
                    slot,
                    self.mode,
                    values.iter().map(CounterCell::Counts),
                    rvs(),
                    limits,
                )
            }
            NativeStats::Timestamps(stats) => {
                let values = stats.get(&slot.index, 0).map_err(|_| ReadStage::Stats)?;
                self.cpu_count(values.len(), ReadStage::Stats)?;
                CounterRow::fold(
                    slot,
                    self.mode,
                    values.iter().map(CounterCell::Timestamps),
                    rvs(),
                    limits,
                )
            }
            NativeStats::Latency(stats) => {
                let values = stats.get(&slot.index, 0).map_err(|_| ReadStage::Stats)?;
                self.cpu_count(values.len(), ReadStage::Stats)?;
                CounterRow::fold(
                    slot,
                    self.mode,
                    values.iter().map(CounterCell::Latency),
                    rvs(),
                    limits,
                )
            }
        })
    }
    fn health(&self) -> Result<CounterHealth, ReadStage> {
        let read = |index| -> Result<bool, ReadStage> {
            let values = self.health.get(&index, 0).map_err(|_| ReadStage::Health)?;
            self.cpu_count(values.len(), ReadStage::Health)?;
            Ok(values.iter().any(|&value| value != 0))
        };
        Ok(CounterHealth {
            saturated: read(0)?,
            contended: read(1)?,
        })
    }
    fn kernel(&self) -> Result<KernelEvidence, ReadStage> {
        let owner = self
            .owner
            .get(&0, 0)
            .map_err(|_| ReadStage::KernelEvidence)?;
        let cookie = self
            .cookie
            .get(&0, 0)
            .map_err(|_| ReadStage::KernelEvidence)?;
        let root = self
            .root
            .get(&0, 0)
            .map_err(|_| ReadStage::KernelEvidence)?;
        if owner.limit != u64::from(NATIVE_STARTS) + 64
            || cookie.limit != IMAGE_IDENTITY_TICKET_LIMIT
        {
            return Err(ReadStage::KernelEvidence);
        }
        let read = |index| -> Result<u64, ReadStage> {
            let values = self
                .evidence
                .get(&index, 0)
                .map_err(|_| ReadStage::KernelEvidence)?;
            self.cpu_count(values.len(), ReadStage::KernelEvidence)?;
            Ok(saturating_total(values.iter().copied()))
        };
        Ok(KernelEvidence {
            ring_loss: read(EVIDENCE_RING_LOSS)?,
            start_insert_failures: read(EVIDENCE_START_INSERT_FAILURES)?,
            unmatched_returns: read(EVIDENCE_UNMATCHED_RETURNS)?,
            rv_update_failures: read(EVIDENCE_RV_UPDATE_FAILURES)?,
            cgroup_scope_failures: read(EVIDENCE_CGROUP_SCOPE_FAILURES)?,
            semantic_capture_failures: read(EVIDENCE_SEMANTIC_CAPTURE_FAILURES)?,
            template_tail_failures: read(EVIDENCE_TEMPLATE_TAIL_FAILURES)?,
            unregistered_mechanisms: read(EVIDENCE_UNREGISTERED_MECHANISMS)?,
            abi_refusals: read(EVIDENCE_ABI_REFUSALS)?,
            control: KernelControl::from_cells(Some(owner), Some(cookie), Some(root)),
            unknown_cells: 0,
        })
    }
    fn now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::identity::PinnedObjectId;
    use crate::fixture_guard::DieWithParent as _;
    use crate::metrics::KernelEvidence;
    use crate::metrics::counter_collector::{
        CounterCell, CounterCollector, CounterField, CounterHealth, CounterIssue, CounterLimits,
        CounterObservation, CounterRow, ReadStage, ReadWindow,
    };
    use crate::plan::{AttachKey, AttachPlan, Slot};
    use crate::semantics_edge::resources::{SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool};
    use aya::maps::{Array, Map, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues};
    use aya_obj::generated::bpf_map_type;
    use p11scope_ebpf_common::{
        CountStats, CounterMode, ImageIdentityControl, RootAffiliationControl, RvKey, SlotStats,
        ThreadOwnerControl, TimestampStats,
    };
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::num::NonZeroU64;

    const LIMITS: CounterLimits = CounterLimits {
        rows: 4,
        rv_keys: 12,
    };
    const HIGH_RV: u64 = 0x1_0000_0001;

    fn slot(index: u32, object: u32) -> Slot {
        Slot {
            index,
            descriptor_index: 0,
            object: PinnedObjectId(object),
            object_path: "/provider.so".into(),
            file_offset: 0x80,
            names: if index == 0 {
                vec!["alias-a".into(), "alias-b".into()]
            } else {
                vec!["alias-a".into()]
            },
            aliased: index == 0,
            semantics: crate::kinds::DESCRIPTORS[0],
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![],
        }
    }

    fn plan() -> AttachPlan {
        AttachPlan::from_slots(vec![slot(0, 1), slot(1, 2)])
    }

    fn test_pool() -> SemanticResourcePool {
        SemanticResourcePool::reference_limit(32 * 1024 * 1024)
    }

    #[test]
    fn reader_shape_causes_are_distinct_and_complete() {
        let mut seen = Vec::with_capacity(ReaderShapeCause::ALL.len());
        for cause in ReaderShapeCause::ALL {
            assert!(
                !seen.contains(&cause),
                "duplicate reader shape cause: {cause:?}"
            );
            seen.push(cause);
        }
        assert_eq!(
            ReaderShapeCause::ALL.len(),
            36,
            "every new cause variant must join ALL"
        );
    }

    #[test]
    fn banked_stats_view_follows_the_aggregate_template() {
        // Fixed native artifacts carry a per-mode STATS template, so the
        // view shape equals the mode there.
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            assert_eq!(stats_view_shape(mode, mode), mode, "{mode:?}");
        }
        // Bank objects carry the legacy 24-byte aggregate template in every
        // mode; only the bank cells vary. The typed view must follow the
        // aggregate template, never the cell mode: a timestamps/latency view
        // over the 24-byte map refuses with a shape error.
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            assert_eq!(
                stats_view_shape(mode, CounterMode::Counts),
                CounterMode::Counts,
                "{mode:?} banked read over the legacy aggregate"
            );
        }
    }

    fn key(slot: u32, rv: u64) -> RvKey {
        RvKey { slot, _pad: 0, rv }
    }

    /// Only the native I/O boundary is scripted. Acquisition, checked wire
    /// folds, resource ownership and collector transactions are production.
    struct Scripted {
        mode: CounterMode,
        cpus: usize,
        stats: BTreeMap<u32, Vec<SlotStats>>,
        rvs: Vec<(RvKey, [u64; 2])>,
        rv_lookup: Option<BTreeMap<(u32, u64), [u64; 2]>>,
        published: Option<crate::attach::counter_banks::CounterPublishedSnapshot>,
        health: CounterHealth,
        kernel: KernelEvidence,
        routing: Option<CounterIssue>,
        fault_bits: u64,
        fail: Option<ReadStage>,
        accesses: Cell<usize>,
        rv_reads: Cell<usize>,
        clocks: [Option<u64>; 2],
        clock_reads: Cell<usize>,
    }

    impl Scripted {
        fn sample(mode: CounterMode, later: bool) -> Self {
            let (entered, returned, errors, total_ns, max_ns, rv) = if later {
                (8, 9, 2, 90, 25, [4, 2, 3])
            } else {
                (3, 5, 1, 50, 20, [2, 1, 2])
            };
            let mut buckets = [0; 32];
            buckets[7] = if later { 4 } else { 2 };
            buckets[31] = if later { 5 } else { 3 };
            Self {
                mode,
                cpus: 2,
                stats: BTreeMap::from([
                    (
                        0,
                        vec![
                            SlotStats {
                                entered,
                                returned,
                                errors,
                                total_ns,
                                max_ns,
                                buckets,
                            },
                            SlotStats::ZERO,
                        ],
                    ),
                    (
                        1,
                        vec![
                            SlotStats {
                                entered: if later { 2 } else { 1 },
                                returned: if later { 2 } else { 1 },
                                ..SlotStats::ZERO
                            },
                            SlotStats::ZERO,
                        ],
                    ),
                ]),
                rvs: vec![
                    (key(0, 0), [rv[0], 0]),
                    (key(0, HIGH_RV), [rv[1], 0]),
                    (key(0, u64::MAX), [rv[2], 0]),
                ],
                rv_lookup: None,
                published: None,
                health: CounterHealth::default(),
                kernel: KernelEvidence::default(),
                fail: None,
                routing: None,
                fault_bits: 0,
                accesses: Cell::new(0),
                rv_reads: Cell::new(0),
                clocks: if later {
                    [Some(30), Some(40)]
                } else {
                    [Some(10), Some(20)]
                },
                clock_reads: Cell::new(0),
            }
        }

        fn access(&self, stage: ReadStage) -> Result<(), ReadStage> {
            self.accesses.set(self.accesses.get() + 1);
            if self.fail == Some(stage) && (stage != ReadStage::Rvs || self.rv_reads.get() == 2) {
                Err(stage)
            } else {
                Ok(())
            }
        }
    }

    impl CounterSource for Scripted {
        fn mode(&self) -> CounterMode {
            self.mode
        }
        fn possible_cpus(&self) -> usize {
            self.cpus
        }
        fn published_snapshot(
            &self,
        ) -> Option<&crate::attach::counter_banks::CounterPublishedSnapshot> {
            self.published.as_ref()
        }
        fn routing(&self) -> Result<Option<CounterIssue>, ReadStage> {
            // The scripted override applies only with zero fault bits; any
            // nonzero bits run the single production policy, so scripted
            // and production routing cannot disagree.
            if self.fault_bits == 0 {
                return Ok(self.routing);
            }
            Ok(super::bank_fault_issue(
                crate::attach::counter_banks::BankReadStatus::Healthy,
                self.fault_bits,
            ))
        }
        fn rv_exhausted(&self) -> Result<bool, ReadStage> {
            use crate::attach::counter_banks::BANK_RV_FAULT;
            Ok(self.fault_bits & BANK_RV_FAULT != 0)
        }
        fn rv_keys(&self) -> impl Iterator<Item = Result<RvKey, ReadStage>> + '_ {
            self.rvs.iter().map(|(key, _)| Ok(*key))
        }
        fn rv_total(&self, wanted: &RvKey) -> Result<Result<u64, CounterIssue>, ReadStage> {
            self.rv_reads.set(self.rv_reads.get() + 1);
            self.access(ReadStage::Rvs)?;
            let values = if let Some(lookup) = &self.rv_lookup {
                lookup.get(&(wanted.slot, wanted.rv)).unwrap()
            } else {
                &self
                    .rvs
                    .iter()
                    .find(|(key, _)| (key.slot, key.rv) == (wanted.slot, wanted.rv))
                    .unwrap()
                    .1
            };
            Ok(values[0]
                .checked_add(values[1])
                .ok_or(CounterIssue::FoldOverflow(CounterField::Rv(wanted.rv))))
        }
        fn fold_row(
            &self,
            slot: &Slot,
            rvs: &[(RvKey, u64)],
            limits: CounterLimits,
        ) -> Result<Result<CounterRow, CounterIssue>, ReadStage> {
            self.access(ReadStage::Stats)?;
            let values = self.stats.get(&slot.index).ok_or(ReadStage::Stats)?;
            let rvs = || rvs.iter().copied();
            Ok(match self.mode {
                CounterMode::Counts => {
                    let cells: Vec<_> = values
                        .iter()
                        .map(|v| CountStats {
                            entered: v.entered,
                            returned: v.returned,
                            errors: v.errors,
                        })
                        .collect();
                    CounterRow::fold(
                        slot,
                        self.mode,
                        cells.iter().map(CounterCell::Counts),
                        rvs(),
                        limits,
                    )
                }
                CounterMode::Timestamps => {
                    let cells: Vec<_> = values
                        .iter()
                        .map(|v| TimestampStats {
                            entered: v.entered,
                            returned: v.returned,
                            errors: v.errors,
                            total_ns: v.total_ns,
                            max_ns: v.max_ns,
                        })
                        .collect();
                    CounterRow::fold(
                        slot,
                        self.mode,
                        cells.iter().map(CounterCell::Timestamps),
                        rvs(),
                        limits,
                    )
                }
                CounterMode::Latency => CounterRow::fold(
                    slot,
                    self.mode,
                    values.iter().map(CounterCell::Latency),
                    rvs(),
                    limits,
                ),
            })
        }
        fn health(&self) -> Result<CounterHealth, ReadStage> {
            self.access(ReadStage::Health)?;
            Ok(self.health)
        }
        fn kernel(&self) -> Result<KernelEvidence, ReadStage> {
            self.access(ReadStage::KernelEvidence)?;
            Ok(self.kernel)
        }
        fn now(&self) -> Option<u64> {
            let index = self.clock_reads.get();
            self.clock_reads.set(index + 1);
            self.clocks[index % 2]
        }
    }

    #[test]
    fn banked_fold_failure_partitions_rows_with_named_gap() {
        // One slot's STATS cell is unreadable (its bank fails to fold);
        // the readable slot's rows stay exact with a named gap count,
        // instead of voiding every bank.
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut source = Scripted::sample(CounterMode::Counts, false);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(2, last_stats);
        source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
        source.published = Some(snapshot);
        // Drop one slot's STATS: only its bank fails to fold.
        source.stats.remove(&2);
        let limits = CounterLimits {
            rows: 3,
            rv_keys: 12,
        };
        let read = acquire(
            &source,
            NonZeroU64::new(19).unwrap(),
            &history,
            limits,
            &pool.reserver(),
        )
        .expect("one bad bank cell must not void the readable bank");
        let view = read.view();
        let rows = view.rows.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].view().slot, 0);
        assert_eq!(rows[0].view().returned, 5);
        assert_eq!(rows[1].view().slot, 2);
        assert_eq!(
            (
                rows[1].view().entered,
                rows[1].view().returned,
                rows[1].view().errors
            ),
            (0, 0, 0),
            "failed slot folds zero as unknown"
        );
        assert!(rows[1].view().rv_counts.is_empty());
        assert_eq!(view.gaps.failed_slots, 1);
        assert!(!view.gaps.health_failed);
        assert!(!view.gaps.kernel_failed);
    }

    #[test]
    fn first_read_fold_gap_keeps_rows_slot_aligned() {
        // A first-read bank gap must not shorten the row vector: the
        // failed non-last slot folds a zero placeholder (unknown, named
        // by failed_slots) so the rows stay slot-aligned with later
        // exact reads instead of latching Topology on a positional
        // mismatch.
        let pool = test_pool();
        let history = plan();
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.stats.remove(&0);
        let read = acquire(
            &source,
            NonZeroU64::new(19).unwrap(),
            &history,
            CounterLimits {
                rows: 3,
                rv_keys: 12,
            },
            &pool.reserver(),
        )
        .expect("a first-read bank gap must stay slot-aligned");
        let view = read.view();
        let rows = view.rows.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].view().slot, 0);
        assert_eq!(
            (
                rows[0].view().entered,
                rows[0].view().returned,
                rows[0].view().errors
            ),
            (0, 0, 0),
            "failed slot folds zero as unknown"
        );
        assert!(
            rows[0].view().rv_counts.is_empty(),
            "failed slot drops its RVs like the legacy zero-with-gap path"
        );
        assert_eq!(rows[1].view().slot, 1);
        assert_eq!(rows[1].view().returned, 1);
        assert_eq!(view.gaps.failed_slots, 1);
        assert!(!view.gaps.health_failed);
        assert!(!view.gaps.kernel_failed);
    }

    #[test]
    fn first_read_fold_gap_then_exact_recovers_without_latch() {
        // First read gaps a non-last slot, the second exact read must
        // telescope from the partial baseline, and a third exact read
        // must still advance (no sticky Topology latch).
        let pool = test_pool();
        let history = plan();
        let limits = CounterLimits {
            rows: 4,
            rv_keys: 12,
        };
        let generation = NonZeroU64::new(19).unwrap();
        let mut collector = CounterCollector::new(limits, pool.reserver());
        let mut gapped = Scripted::sample(CounterMode::Counts, false);
        gapped.stats.remove(&0);
        let initial = acquire(&gapped, generation, &history, limits, &pool.reserver()).unwrap();
        assert_eq!(initial.view().gaps.failed_slots, 1);
        assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
        let exact = Scripted::sample(CounterMode::Counts, true);
        let second = acquire(&exact, generation, &history, limits, &pool.reserver()).unwrap();
        assert!(second.view().gaps.is_clean());
        let observed = collector.observe(Ok(second));
        let CounterObservation::Advanced { deltas, .. } = observed else {
            panic!("exact recovery after a first-read bank gap must telescope, got {observed:?}");
        };
        assert_eq!(
            deltas
                .iter()
                .map(|delta| (delta.slot, delta.entered, delta.returned))
                .collect::<Vec<_>>(),
            [(0, 8, 9), (1, 1, 1)],
            "telescoped deltas count from the zero placeholder"
        );
        let again = Scripted::sample(CounterMode::Counts, true);
        let third = acquire(&again, generation, &history, limits, &pool.reserver()).unwrap();
        assert!(
            matches!(
                collector.observe(Ok(third)),
                CounterObservation::Advanced { .. }
            ),
            "a third exact read must still advance, not latch"
        );
    }

    #[test]
    fn generation_change_fold_gap_then_exact_recovers_without_latch() {
        // Same recovery across a generation change: the new
        // generation's first read gaps a non-last slot, the next
        // exact read in that generation must telescope.
        let pool = test_pool();
        let history = plan();
        let limits = CounterLimits {
            rows: 4,
            rv_keys: 12,
        };
        let mut collector = CounterCollector::new(limits, pool.reserver());
        let first = Scripted::sample(CounterMode::Counts, false);
        let initial = acquire(
            &first,
            NonZeroU64::new(19).unwrap(),
            &history,
            limits,
            &pool.reserver(),
        )
        .unwrap();
        assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
        let mut gapped = Scripted::sample(CounterMode::Counts, true);
        gapped.stats.remove(&0);
        let changed = acquire(
            &gapped,
            NonZeroU64::new(20).unwrap(),
            &history,
            limits,
            &pool.reserver(),
        )
        .unwrap();
        assert_eq!(changed.view().gaps.failed_slots, 1);
        assert_eq!(
            collector.observe(Ok(changed)),
            CounterObservation::GenerationChanged {
                previous: 19,
                current: 20,
            }
        );
        let exact = Scripted::sample(CounterMode::Counts, true);
        let recovered = acquire(
            &exact,
            NonZeroU64::new(20).unwrap(),
            &history,
            limits,
            &pool.reserver(),
        )
        .unwrap();
        let observed = collector.observe(Ok(recovered));
        assert!(
            matches!(observed, CounterObservation::Advanced { .. }),
            "exact recovery after a generation-change bank gap must telescope, got {observed:?}"
        );
    }

    #[test]
    fn banked_health_failure_degrades_evidence_keeps_folded_rows() {
        // Health read fails after rows folded; rows stay exact with a
        // degraded-evidence gap, instead of voiding the read.
        let pool = test_pool();
        let history = plan();
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.fail = Some(ReadStage::Health);
        let read = acquire(
            &source,
            NonZeroU64::new(19).unwrap(),
            &history,
            CounterLimits {
                rows: 3,
                rv_keys: 12,
            },
            &pool.reserver(),
        )
        .expect("health failure must degrade evidence, not void folded rows");
        let view = read.view();
        assert_eq!(view.rows.unwrap().len(), 2);
        assert!(view.gaps.health_failed);
        assert!(!view.gaps.kernel_failed);
        assert_eq!(view.gaps.failed_slots, 0);
    }

    #[test]
    fn banked_kernel_failure_degrades_evidence_keeps_folded_rows() {
        // Kernel evidence read fails after rows folded; rows stay exact
        // with a degraded-evidence gap, instead of voiding the read.
        let pool = test_pool();
        let history = plan();
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.fail = Some(ReadStage::KernelEvidence);
        let read = acquire(
            &source,
            NonZeroU64::new(19).unwrap(),
            &history,
            CounterLimits {
                rows: 3,
                rv_keys: 12,
            },
            &pool.reserver(),
        )
        .expect("kernel failure must degrade evidence, not void folded rows");
        let view = read.view();
        assert_eq!(view.rows.unwrap().len(), 2);
        assert!(view.gaps.kernel_failed);
        assert!(!view.gaps.health_failed);
        assert_eq!(view.gaps.failed_slots, 0);
    }

    #[test]
    fn banked_exact_acquisition_has_no_gaps() {
        let pool = test_pool();
        let history = plan();
        let source = Scripted::sample(CounterMode::Counts, false);
        let read = acquire(
            &source,
            NonZeroU64::new(19).unwrap(),
            &history,
            CounterLimits {
                rows: 3,
                rv_keys: 12,
            },
            &pool.reserver(),
        )
        .expect("exact bank reads stay exact with no gaps");
        let view = read.view();
        assert_eq!(view.rows.unwrap().len(), 2);
        assert!(view.gaps.is_clean());
        assert_eq!(view.gaps.failed_slots, 0);
        assert!(!view.gaps.health_failed);
        assert!(!view.gaps.kernel_failed);
    }

    #[test]
    fn banked_acquisition_rejects_hole_rvs_and_missing_published_rows() {
        for hole_rv in [true, false] {
            let (_dir, history, snapshot, pool) =
                crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
            assert_eq!(snapshot.original_indices(), [0, 2]);
            let mut source = Scripted::sample(CounterMode::Counts, false);
            let last_stats = source.stats.remove(&1).unwrap();
            source.stats.insert(2, last_stats);
            source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
            source.published = Some(snapshot);
            let limits = CounterLimits {
                rows: 3,
                rv_keys: 12,
            };
            let generation = NonZeroU64::new(19).unwrap();
            let mut collector = CounterCollector::new(limits, pool.reserver());
            let initial = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
            assert_eq!(
                initial
                    .view()
                    .rows
                    .unwrap()
                    .iter()
                    .map(|row| row.view().slot)
                    .collect::<Vec<_>>(),
                [0, 2]
            );
            assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
            let charged = pool.snapshot().charged_bytes;
            source.accesses.set(0);
            source.rv_reads.set(0);
            if hole_rv {
                source.rvs.push((key(1, 0), [0, 0]));
            } else {
                source.stats.remove(&2);
            }
            let read = acquire(&source, generation, &history, limits, &pool.reserver())
                .expect("per-bank gaps must not void the acquisition");
            if !hole_rv {
                assert_eq!(read.view().gaps.failed_slots, 1);
            }
            let observed = collector.observe(Ok(read));
            assert_eq!(
                observed,
                CounterObservation::Unavailable(CounterIssue::Topology)
            );
            let baseline = collector.current().unwrap().view();
            let rows = baseline.rows.unwrap();
            assert_eq!(
                rows.iter()
                    .map(|row| (row.view().slot, row.view().entered, row.view().returned))
                    .collect::<Vec<_>>(),
                [(0, 3, 5), (2, 1, 1)],
                "failed acquisition must retain the complete physical baseline"
            );
            assert_eq!(rows[0].view().rv_counts.get(&HIGH_RV), Some(&1));
            assert_eq!(rows[1].view().rv_counts.get(&0x1_0000_0204), Some(&1));
            assert_eq!(pool.snapshot().charged_bytes, charged);
        }
    }

    #[test]
    fn banked_acquisition_uses_validated_bounds_and_charged_membership() {
        let (_dir, history, snapshot, _owner_pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(true);
        assert_eq!(snapshot.original_indices(), [0, 8191]);
        assert_eq!(
            (
                snapshot.logical_slots(),
                snapshot.rv_keys(),
                snapshot.start_rows(),
                snapshot.possible_cpus()
            ),
            (8192, 65536, 16384, 2)
        );
        let mut source = Scripted::sample(CounterMode::Counts, false);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(8191, last_stats);
        source.rvs = (0..65536)
            .map(|ordinal| {
                let slot = if ordinal < 32768 { 0 } else { 8191 };
                let rv = match ordinal {
                    0 => 7,
                    1 => 0x1_0000_0007,
                    _ => 0x2_0000_0000 + ordinal,
                };
                (key(slot, rv), [1, 0])
            })
            .collect();
        source.rv_lookup = Some(
            source
                .rvs
                .iter()
                .map(|(key, values)| ((key.slot, key.rv), *values))
                .collect(),
        );
        source.published = Some(snapshot);
        let limits = CounterLimits {
            rows: 8192,
            rv_keys: 65536,
        };
        let pool = test_pool();
        let baseline = pool.snapshot().charged_bytes;
        // Probe the separate existing row-storage component. The independent
        // transient lower bound below includes 8192 direct membership bytes.
        let storage = ReadReservation::reserve(2, 65536, &pool.reserver()).unwrap();
        let row_storage = pool.snapshot().charged_bytes - baseline;
        drop(storage);
        let read = acquire(
            &source,
            NonZeroU64::new(23).unwrap(),
            &history,
            limits,
            &pool.reserver(),
        )
        .unwrap();
        let view = read.view();
        let rows = view.rows.unwrap();
        assert_eq!(
            rows.iter().map(|row| row.view().slot).collect::<Vec<_>>(),
            [0, 8191]
        );
        assert_eq!(
            (
                rows[0].view().rv_counts.len(),
                rows[1].view().rv_counts.len()
            ),
            (32768, 32768)
        );
        assert_eq!(rows[0].view().rv_counts.get(&7), Some(&1));
        assert_eq!(rows[0].view().rv_counts.get(&0x1_0000_0007), Some(&1));
        assert_eq!(
            pool.snapshot().charged_bytes,
            baseline + row_storage,
            "only the two authoritative rows retain storage, despite the 8192-position span"
        );
        // 65536*(16-byte key+8-byte total)  + 288 per-CPU scratch  + 160 padding;
        // this old transient allowance does not pay for 8192 membership bytes.
        assert!(pool.snapshot().peak_charged_bytes >= baseline + row_storage + 1_573_312 + 8192);
        drop(read);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
        let refused = SemanticResourcePool::reference_limit(baseline + row_storage + 1_573_312);
        source.accesses.set(0);
        source.rv_reads.set(0);
        assert_eq!(
            acquire(
                &source,
                NonZeroU64::new(23).unwrap(),
                &history,
                limits,
                &refused.reserver()
            )
            .err(),
            Some(ReadStage::Budget)
        );
        assert_eq!((source.accesses.get(), source.rv_reads.get()), (0, 0));
        for bad in [
            CounterLimits {
                rows: 8193,
                rv_keys: 65536,
            },
            CounterLimits {
                rows: 8192,
                rv_keys: 65537,
            },
        ] {
            assert_eq!(
                acquire(
                    &source,
                    NonZeroU64::new(23).unwrap(),
                    &history,
                    bad,
                    &pool.reserver()
                )
                .err(),
                Some(ReadStage::Shape(ReaderShapeCause::PlanLimitsMismatch))
            );
        }
        for cpus in [0, 3] {
            source.cpus = cpus;
            assert_eq!(
                acquire(
                    &source,
                    NonZeroU64::new(23).unwrap(),
                    &history,
                    limits,
                    &pool.reserver()
                )
                .err(),
                Some(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch)),
                "possible CPUs {cpus} against a 2-CPU preparation"
            );
        }
        source.cpus = 2;
        source.mode = CounterMode::Timestamps;
        assert_eq!(
            acquire(
                &source,
                NonZeroU64::new(23).unwrap(),
                &history,
                limits,
                &pool.reserver()
            )
            .err(),
            Some(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch))
        );
        assert!(transient_bytes(CounterMode::Counts, usize::MAX, 65536).is_none());
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            let fixed = Scripted::sample(mode, false);
            assert_eq!(
                acquire(
                    &fixed,
                    NonZeroU64::new(23).unwrap(),
                    &plan(),
                    limits,
                    &pool.reserver()
                )
                .err(),
                Some(ReadStage::Shape(ReaderShapeCause::PlanLimitsMismatch)),
                "format2 bounds must not broaden any ordinary fixed artifact"
            );
        }
    }

    #[test]
    fn banked_source_reports_prepared_mode_and_refuses_mismatch() {
        use crate::attach::counter_banks::tests::growth_snapshot_fixture_for;
        let modes = [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ];
        for mode in modes {
            let (_dir, history, snapshot, pool) = growth_snapshot_fixture_for(mode, false);
            assert_eq!(snapshot.original_indices(), [0, 2]);
            let mut source = Scripted::sample(mode, false);
            let last_stats = source.stats.remove(&1).unwrap();
            source.stats.insert(2, last_stats);
            source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
            source.published = Some(snapshot);
            let read = acquire(
                &source,
                NonZeroU64::new(41).unwrap(),
                &history,
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            let view = read.view();
            assert_eq!(view.mode, mode);
            let rows = view.rows.unwrap();
            assert_eq!(
                rows.iter().map(|row| row.view().slot).collect::<Vec<_>>(),
                [0, 2]
            );
            assert!(rows.iter().all(|row| row.view().mode == mode));
        }
        for prepared in modes {
            for requested in modes {
                if requested == prepared {
                    continue;
                }
                let (_dir, history, snapshot, pool) = growth_snapshot_fixture_for(prepared, false);
                let mut source = Scripted::sample(requested, false);
                let last_stats = source.stats.remove(&1).unwrap();
                source.stats.insert(2, last_stats);
                source.published = Some(snapshot);
                assert_eq!(
                    acquire(
                        &source,
                        NonZeroU64::new(41).unwrap(),
                        &history,
                        LIMITS,
                        &pool.reserver(),
                    )
                    .err(),
                    Some(ReadStage::Shape(ReaderShapeCause::SnapshotModeMismatch)),
                    "{requested:?} source against {prepared:?} preparation"
                );
            }
        }
    }

    fn banked_scripted_sample(
        snapshot: crate::attach::counter_banks::CounterPublishedSnapshot,
        later: bool,
    ) -> Scripted {
        let mut source = Scripted::sample(CounterMode::Counts, later);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(2, last_stats);
        source
            .rvs
            .push((key(2, 0x1_0000_0204), [if later { 2 } else { 1 }, 0]));
        source.published = Some(snapshot);
        source
    }

    #[test]
    fn banked_reader_preserves_physical_prefix_and_routing_health() {
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut collector = CounterCollector::new(LIMITS, pool.reserver());
        let mut source = banked_scripted_sample(snapshot, false);
        assert_eq!(
            collector.observe(acquire(
                &source,
                NonZeroU64::new(5).unwrap(),
                &history,
                LIMITS,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );
        source = banked_scripted_sample(source.published.take().unwrap(), true);
        match collector.observe(acquire(
            &source,
            NonZeroU64::new(5).unwrap(),
            &history,
            LIMITS,
            &pool.reserver(),
        )) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!((deltas[0].slot, deltas[1].slot), (0, 2));
                assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
                assert_eq!(deltas[0].target.object, PinnedObjectId(0));
                assert_eq!(deltas[1].target.object, PinnedObjectId(1));
                assert_eq!(deltas[0].rv_counts.get(&HIGH_RV), Some(&1));
                assert_eq!(deltas[1].rv_counts.get(&0x1_0000_0204), Some(&1));
            }
            other => panic!("actual published physical rows must remain distinct: {other:?}"),
        }
        for issue in [CounterIssue::BankRouting, CounterIssue::BankQuarantined] {
            let (_dir, history, snapshot, pool) =
                crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let mut source = banked_scripted_sample(snapshot, false);
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(6).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Initial
            );
            source = banked_scripted_sample(source.published.take().unwrap(), true);
            source.routing = Some(issue);
            let read = acquire(
                &source,
                NonZeroU64::new(6).unwrap(),
                &history,
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            assert_eq!(
                source.rv_reads.get(),
                0,
                "poisoned Some(snapshot) routing must not sample rows"
            );
            assert_eq!(
                source.accesses.get(),
                2,
                "banked routing still requires both health and kernel reads"
            );
            assert_eq!(
                collector.observe(Ok(read)),
                CounterObservation::Unavailable(issue)
            );
            let baseline = collector.current().unwrap().view();
            assert_eq!(
                baseline
                    .rows
                    .unwrap()
                    .iter()
                    .map(|row| (row.view().slot, row.view().returned))
                    .collect::<Vec<_>>(),
                [(0, 5), (2, 1)]
            );
            source = banked_scripted_sample(source.published.take().unwrap(), true);
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(6).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Unavailable(issue),
                "same-owner clean banked reads cannot erase routing loss"
            );
        }
        for stage in [ReadStage::Health, ReadStage::KernelEvidence] {
            let (_dir, history, snapshot, pool) =
                crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let mut source = banked_scripted_sample(snapshot, false);
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Initial
            );
            source = banked_scripted_sample(source.published.take().unwrap(), true);
            source.routing = Some(CounterIssue::BankRouting);
            source.fail = Some(stage);
            let failed = acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &history,
                LIMITS,
                &pool.reserver(),
            )
            .expect("routing with degraded evidence must not void the read");
            let view = failed.view();
            assert_eq!(view.rows.err(), Some(CounterIssue::BankRouting));
            match stage {
                ReadStage::Health => assert!(view.gaps.health_failed),
                ReadStage::KernelEvidence => assert!(view.gaps.kernel_failed),
                _ => unreachable!(),
            }
            assert_eq!(source.rv_reads.get(), 0);
            assert_eq!(source.accesses.get(), 2);
            assert_eq!(
                collector.observe(Ok(failed)),
                CounterObservation::Unavailable(CounterIssue::BankRouting)
            );
            assert_eq!(
                collector
                    .current()
                    .unwrap()
                    .view()
                    .rows
                    .unwrap()
                    .iter()
                    .map(|row| (row.view().slot, row.view().returned))
                    .collect::<Vec<_>>(),
                [(0, 5), (2, 1)]
            );
            source = banked_scripted_sample(source.published.take().unwrap(), true);
            // Routing refusals stay sticky: a later exact read cannot erase
            // the bank loss, while the complete baseline is preserved above.
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver(),
                )),
                CounterObservation::Unavailable(CounterIssue::BankRouting)
            );
        }
        for saturated in [true, false] {
            let (_dir, history, snapshot, pool) =
                crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let mut source = banked_scripted_sample(snapshot, false);
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(8).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Initial
            );
            source = banked_scripted_sample(source.published.take().unwrap(), true);
            if saturated {
                source.health.saturated = true;
                assert_eq!(
                    collector.observe(acquire(
                        &source,
                        NonZeroU64::new(8).unwrap(),
                        &history,
                        LIMITS,
                        &pool.reserver()
                    )),
                    CounterObservation::Unavailable(CounterIssue::ProducerSaturated)
                );
                assert_eq!(
                    collector
                        .current()
                        .unwrap()
                        .view()
                        .rows
                        .unwrap()
                        .iter()
                        .map(|row| row.view().returned)
                        .collect::<Vec<_>>(),
                    [5, 1]
                );
            } else {
                // A counted RV loss advances with exact deltas instead of
                // latching; the RV table reads as a lower bound.
                source.kernel.rv_update_failures = 1;
                match collector.observe(acquire(
                    &source,
                    NonZeroU64::new(8).unwrap(),
                    &history,
                    LIMITS,
                    &pool.reserver(),
                )) {
                    CounterObservation::Advanced { deltas, .. } => {
                        assert_eq!((deltas[0].slot, deltas[1].slot), (0, 2));
                        assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
                        assert_eq!(deltas[0].rv_counts.get(&HIGH_RV), Some(&1));
                        assert_eq!(deltas[1].rv_counts.get(&0x1_0000_0204), Some(&1));
                    }
                    other => panic!("a counted loss must advance with exact deltas: {other:?}"),
                }
                assert_eq!(
                    collector
                        .current()
                        .unwrap()
                        .view()
                        .kernel
                        .rv_update_failures,
                    1,
                    "the loss rides the accepted read"
                );
            }
        }
    }

    #[test]
    fn counter_reader_failures_preserve_complete_baselines() {
        // Advancing on partial RV acquisition, or hiding native read
        // failures, breaks the hand-computed 5/4/1 continuation. Per-bank
        // STATS/health/evidence failures partition with named gaps instead
        // of voiding, preserving the complete baseline as stale.
        for stage in [
            ReadStage::Rvs,
            ReadStage::Stats,
            ReadStage::Health,
            ReadStage::KernelEvidence,
        ] {
            let pool = test_pool();
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let initial = acquire(
                &Scripted::sample(CounterMode::Latency, false),
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            assert_eq!(collector.observe(Ok(initial)), CounterObservation::Initial);
            let before = pool.snapshot().charged_bytes;
            let mut failed = Scripted::sample(CounterMode::Latency, true);
            failed.fail = Some(stage);
            let refusal = acquire(
                &failed,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            );
            if stage == ReadStage::Rvs {
                assert_eq!(refusal.err(), Some(stage));
            } else {
                let read = refusal.expect("per-bank gaps must not void the read");
                let view = read.view();
                match stage {
                    ReadStage::Stats => assert_eq!(view.gaps.failed_slots, 2),
                    ReadStage::Health => assert!(view.gaps.health_failed),
                    ReadStage::KernelEvidence => assert!(view.gaps.kernel_failed),
                    _ => unreachable!(),
                }
                assert_eq!(
                    collector.observe(Ok(read)),
                    CounterObservation::Unavailable(if stage == ReadStage::Stats {
                        CounterIssue::Topology
                    } else {
                        CounterIssue::KernelEvidence
                    }),
                );
            }
            assert_eq!(
                pool.snapshot().charged_bytes,
                before,
                "failed source storage leaked"
            );
            let later = acquire(
                &Scripted::sample(CounterMode::Latency, true),
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            match collector.observe(Ok(later)) {
                CounterObservation::Advanced { deltas, .. } => {
                    assert_eq!(
                        (deltas[0].entered, deltas[0].returned, deltas[0].errors),
                        (5, 4, 1)
                    );
                    assert_eq!(
                        deltas[0].rv_counts,
                        BTreeMap::from([(0, 2), (HIGH_RV, 1), (u64::MAX, 1)])
                    );
                    assert_eq!((deltas[0].buckets[7], deltas[0].buckets[31]), (2, 2));
                }
                other => panic!("complete continuation must telescope: {other:?}"),
            }
        }
        // A refused envelope must precede even the first native value lookup.
        let pool = test_pool();
        pool.reference_set_limit(SEMANTIC_TRANSITION_SCRATCH + 1);
        let source = Scripted::sample(CounterMode::Counts, false);
        assert_eq!(
            acquire(
                &source,
                NonZeroU64::new(1).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )
            .err(),
            Some(ReadStage::Budget)
        );
        assert_eq!(source.accesses.get(), 0);
        assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
        let pool = test_pool();
        let mut huge = Scripted::sample(CounterMode::Counts, false);
        huge.cpus = usize::MAX;
        assert_eq!(
            acquire(
                &huge,
                NonZeroU64::new(1).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver()
            )
            .err(),
            Some(ReadStage::Budget)
        );
        assert_eq!(huge.accesses.get(), 0);
        assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);

        for mutation in 0..5 {
            let pool = test_pool();
            let mut source = Scripted::sample(CounterMode::Counts, false);
            match mutation {
                0 => source.rvs[0].0._pad = 1,
                1 => source.rvs[0].0.slot = 3,
                2 => source.rvs.push(source.rvs[0]),
                3 => source.rvs = vec![source.rvs[0]; 13],
                4 => source.rvs[0].1 = [u64::MAX, 1],
                _ => unreachable!(),
            }
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let read = acquire(
                &source,
                NonZeroU64::new(1).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )
            .unwrap();
            let expected = if mutation == 4 {
                CounterIssue::FoldOverflow(CounterField::Rv(0))
            } else if mutation == 3 {
                CounterIssue::Limits
            } else {
                CounterIssue::Topology
            };
            assert_eq!(
                collector.observe(Ok(read)),
                CounterObservation::Unavailable(expected)
            );
        }
    }

    #[test]
    fn counter_reader_windows_preserve_sampled_component_semantics() {
        // Clamping entered, requiring RV-sum agreement, losing physical inode
        // identity, or treating a bad clock as zero duration breaks this.
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            let pool = test_pool();
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let mut initial = Scripted::sample(mode, false);
            initial.rvs[0].1 = [1, 0]; // sampled RV sum deliberately differs from returned=5
            assert_eq!(
                collector.observe(acquire(
                    &initial,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Initial
            );
            let mut later = Scripted::sample(mode, true);
            later.clocks = [Some(60), Some(50)];
            match collector.observe(acquire(
                &later,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )) {
                CounterObservation::Advanced {
                    deltas,
                    before,
                    after,
                } => {
                    assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
                    assert_eq!(
                        deltas[0].target,
                        AttachKey {
                            object: PinnedObjectId(1),
                            file_offset: 0x80
                        }
                    );
                    assert_eq!(
                        deltas[1].target,
                        AttachKey {
                            object: PinnedObjectId(2),
                            file_offset: 0x80
                        }
                    );
                    assert_eq!(
                        before,
                        Some(ReadWindow {
                            started_ns: 10,
                            finished_ns: 20
                        })
                    );
                    assert_eq!(after, None);
                    assert_eq!(
                        (deltas[0].total_ns, deltas[0].max_ns),
                        if mode == CounterMode::Counts {
                            (0, 0)
                        } else {
                            (40, 25)
                        }
                    );
                    assert_eq!(
                        (deltas[0].buckets[7], deltas[0].buckets[31]),
                        if mode == CounterMode::Latency {
                            (2, 2)
                        } else {
                            (0, 0)
                        }
                    );
                }
                other => panic!("component-wise live read must remain usable: {other:?}"),
            }
        }
        for (health, kernel, issue) in [
            (
                CounterHealth {
                    saturated: true,
                    contended: false,
                },
                KernelEvidence::default(),
                Some(CounterIssue::ProducerSaturated),
            ),
            (
                CounterHealth {
                    saturated: false,
                    contended: true,
                },
                KernelEvidence::default(),
                Some(CounterIssue::Contended),
            ),
            (
                CounterHealth::default(),
                KernelEvidence {
                    start_insert_failures: 1,
                    ..KernelEvidence::default()
                },
                None,
            ),
            (
                CounterHealth::default(),
                KernelEvidence {
                    rv_update_failures: 1,
                    ..KernelEvidence::default()
                },
                None,
            ),
        ] {
            let pool = test_pool();
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let mut source = Scripted::sample(CounterMode::Counts, false);
            source.health = health;
            source.kernel = kernel;
            let first = collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            ));
            let clean = || {
                acquire(
                    &Scripted::sample(CounterMode::Counts, false),
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver(),
                )
            };
            let second = collector.observe(clean());
            match issue {
                Some(expected) => {
                    assert_eq!(first, CounterObservation::Unavailable(expected));
                    assert_eq!(second, CounterObservation::Unavailable(expected));
                }
                None => {
                    // A counted loss installs a baseline and the next
                    // same-generation read advances from it.
                    assert_eq!(first, CounterObservation::Initial);
                    assert!(
                        matches!(second, CounterObservation::Advanced { .. }),
                        "a loss-carrying baseline must advance, not latch"
                    );
                }
            }
            assert_eq!(
                collector.observe(acquire(
                    &Scripted::sample(CounterMode::Counts, false),
                    NonZeroU64::new(8).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::GenerationChanged {
                    previous: 7,
                    current: 8
                }
            );
        }
    }

    fn native_map(kind: bpf_map_type, key: u32, value: u32, count: u32) -> Map {
        let object = aya_obj::Map::new_from_params(kind as u32, key, value, count, 0);
        let data = MapData::create(object, "counter_fixture", None)
            .expect("actual native map creation is required; no skip");
        match kind {
            bpf_map_type::BPF_MAP_TYPE_PERCPU_ARRAY => Map::PerCpuArray(data),
            bpf_map_type::BPF_MAP_TYPE_PERCPU_HASH => Map::PerCpuHashMap(data),
            bpf_map_type::BPF_MAP_TYPE_LRU_PERCPU_HASH => Map::PerCpuLruHashMap(data),
            bpf_map_type::BPF_MAP_TYPE_ARRAY => Map::Array(data),
            bpf_map_type::BPF_MAP_TYPE_HASH => Map::HashMap(data),
            _ => unreachable!(),
        }
    }

    fn native_maps(mode: CounterMode) -> BTreeMap<&'static str, Map> {
        use bpf_map_type::*;
        let stats_bytes = match mode {
            CounterMode::Counts => 24,
            CounterMode::Timestamps => 40,
            CounterMode::Latency => 296,
        };
        let mut maps = BTreeMap::from([
            (
                "STATS",
                native_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, stats_bytes, 512),
            ),
            (
                "RV_COUNTS",
                native_map(BPF_MAP_TYPE_PERCPU_HASH, 16, 8, 4096),
            ),
            ("START", native_map(BPF_MAP_TYPE_HASH, 16, 288, 16384)),
            (
                "COUNTER_HEALTH",
                native_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 2),
            ),
            ("EVIDENCE", native_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 11)),
            ("OWNER_CTL", native_map(BPF_MAP_TYPE_ARRAY, 4, 56, 1)),
            ("COOKIE_CTL", native_map(BPF_MAP_TYPE_ARRAY, 4, 40, 1)),
            ("ROOT_CTL", native_map(BPF_MAP_TYPE_ARRAY, 4, 64, 1)),
        ]);
        Array::<_, ThreadOwnerControl>::try_from(maps.get_mut("OWNER_CTL").unwrap())
            .unwrap()
            .set(
                0,
                ThreadOwnerControl {
                    limit: 16448,
                    ..ThreadOwnerControl::default()
                },
                0,
            )
            .unwrap();
        Array::<_, ImageIdentityControl>::try_from(maps.get_mut("COOKIE_CTL").unwrap())
            .unwrap()
            .set(
                0,
                ImageIdentityControl {
                    limit: 262144,
                    ..ImageIdentityControl::default()
                },
                0,
            )
            .unwrap();
        maps
    }

    fn native_values<T: aya::Pod + Copy>(first: T, zero: T) -> PerCpuValues<T> {
        let count = aya::util::nr_cpus().unwrap();
        let mut values = vec![zero; count];
        values[0] = first;
        PerCpuValues::try_from(values).unwrap()
    }

    fn native_pair_values<T: aya::Pod + Copy>(ends: [T; 2], zero: T) -> PerCpuValues<T> {
        let count = aya::util::nr_cpus().unwrap();
        assert!(
            count >= 2,
            "native counter positives require at least two possible CPUs"
        );
        let mut values = vec![zero; count];
        values[0] = ends[0];
        values[count - 1] = ends[1];
        PerCpuValues::try_from(values).unwrap()
    }

    fn write_native(maps: &mut BTreeMap<&'static str, Map>, mode: CounterMode, later: bool) {
        let source = Scripted::sample(mode, later);
        for index in [0, 1] {
            let mut first = source.stats[&index][0];
            let mut last = SlotStats::ZERO;
            if index == 0 {
                // Preserve literal aggregate 3/5/1/50/20 -> 8/9/2/90/25,
                // but require the reader to consume a nonzero last CPU.
                last.entered = if later { 3 } else { 1 };
                last.returned = if later { 4 } else { 2 };
                last.errors = u64::from(later);
                last.total_ns = if later { 30 } else { 20 };
                last.max_ns = if later { 18 } else { 15 };
                last.buckets[7] = if later { 2 } else { 1 };
                last.buckets[31] = if later { 2 } else { 1 };
                first.entered -= last.entered;
                first.returned -= last.returned;
                first.errors -= last.errors;
                first.total_ns -= last.total_ns;
                first.buckets[7] -= last.buckets[7];
                first.buckets[31] -= last.buckets[31];
            } else {
                last = first;
                first = SlotStats::ZERO;
            }
            let cells = [first, last];
            match mode {
                CounterMode::Counts => {
                    PerCpuArray::<_, CountStats>::try_from(maps.get_mut("STATS").unwrap())
                        .unwrap()
                        .set(
                            index,
                            native_pair_values(
                                cells.map(|cell| CountStats {
                                    entered: cell.entered,
                                    returned: cell.returned,
                                    errors: cell.errors,
                                }),
                                CountStats::default(),
                            ),
                            0,
                        )
                        .unwrap()
                }
                CounterMode::Timestamps => {
                    PerCpuArray::<_, TimestampStats>::try_from(maps.get_mut("STATS").unwrap())
                        .unwrap()
                        .set(
                            index,
                            native_pair_values(
                                cells.map(|cell| TimestampStats {
                                    entered: cell.entered,
                                    returned: cell.returned,
                                    errors: cell.errors,
                                    total_ns: cell.total_ns,
                                    max_ns: cell.max_ns,
                                }),
                                TimestampStats::default(),
                            ),
                            0,
                        )
                        .unwrap()
                }
                CounterMode::Latency => {
                    PerCpuArray::<_, SlotStats>::try_from(maps.get_mut("STATS").unwrap())
                        .unwrap()
                        .set(index, native_pair_values(cells, SlotStats::ZERO), 0)
                        .unwrap()
                }
            }
        }
        let mut rvs =
            PerCpuHashMap::<_, RvKey, u64>::try_from(maps.get_mut("RV_COUNTS").unwrap()).unwrap();
        for (key, values) in source.rvs {
            let last = if later && key.rv != HIGH_RV { 2 } else { 1 };
            rvs.insert(key, native_pair_values([values[0] - last, last], 0), 0)
                .unwrap();
        }
    }

    #[test]
    #[ignore = "requires an explicitly granted native map-only BPF lane; no attach/program load"]
    fn counter_reader_native_maps_match_all_modes() {
        // Actual Aya map creation/update/info/lookup validates the native ABI,
        // possible-CPU fold and full64 key path; a scripted source cannot.
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            let pool = test_pool();
            let mut maps = native_maps(mode);
            write_native(&mut maps, mode, false);
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            let source = NativeSource::new(|name| maps.get(name), mode).unwrap();
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Initial
            );
            write_native(&mut maps, mode, true);
            let source = NativeSource::new(|name| maps.get(name), mode).unwrap();
            match collector.observe(acquire(
                &source,
                NonZeroU64::new(7).unwrap(),
                &plan(),
                LIMITS,
                &pool.reserver(),
            )) {
                CounterObservation::Advanced { deltas, .. } => {
                    assert_eq!(
                        (
                            deltas[0].slot,
                            deltas[0].entered,
                            deltas[0].returned,
                            deltas[0].errors
                        ),
                        (0, 5, 4, 1)
                    );
                    assert_eq!(
                        deltas[0].rv_counts,
                        BTreeMap::from([(0, 2), (HIGH_RV, 1), (u64::MAX, 1)])
                    );
                    assert_eq!(
                        deltas[0].target,
                        AttachKey {
                            object: PinnedObjectId(1),
                            file_offset: 0x80
                        }
                    );
                    assert_eq!(
                        deltas[1].target,
                        AttachKey {
                            object: PinnedObjectId(2),
                            file_offset: 0x80
                        }
                    );
                    assert_eq!(
                        (deltas[0].total_ns, deltas[0].max_ns),
                        if mode == CounterMode::Counts {
                            (0, 0)
                        } else {
                            (40, 25)
                        }
                    );
                    assert_eq!(
                        (deltas[0].buckets[7], deltas[0].buckets[31]),
                        if mode == CounterMode::Latency {
                            (2, 2)
                        } else {
                            (0, 0)
                        }
                    );
                }
                other => panic!("actual native read failed: {other:?}"),
            }
        }
    }

    /// Health and loss never corrupt the acquired rows: every
    /// health/loss combination acquires `Ok` rows, and only the health
    /// arms latch — a counted loss installs a baseline whatever the
    /// health flags say.
    #[test]
    fn counter_health_loss_matrix_keeps_rows_through_acquire() {
        let healths = [
            CounterHealth::default(),
            CounterHealth {
                saturated: true,
                contended: false,
            },
            CounterHealth {
                saturated: false,
                contended: true,
            },
        ];
        let kernels = [
            KernelEvidence::default(),
            KernelEvidence {
                start_insert_failures: 1,
                ..KernelEvidence::default()
            },
            KernelEvidence {
                rv_update_failures: 1,
                ..KernelEvidence::default()
            },
        ];
        for health in healths {
            for kernel in &kernels {
                let pool = test_pool();
                let mut collector = CounterCollector::new(LIMITS, pool.reserver());
                let mut source = Scripted::sample(CounterMode::Counts, false);
                source.health = health;
                source.kernel = *kernel;
                let read = acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver(),
                )
                .unwrap();
                assert!(
                    read.view().rows.is_ok(),
                    "health {health:?} with kernel {kernel:?} must acquire rows"
                );
                let expected = if health.saturated {
                    CounterObservation::Unavailable(CounterIssue::ProducerSaturated)
                } else if health.contended {
                    CounterObservation::Unavailable(CounterIssue::Contended)
                } else {
                    // A counted loss installs a baseline; the loss value
                    // plays no part in the outcome.
                    CounterObservation::Initial
                };
                assert_eq!(collector.observe(Ok(read)), expected);
            }
        }
    }

    #[test]
    #[ignore = "requires an explicitly granted native map-only BPF lane; no attach/program load"]
    fn counter_reader_requires_exact_maps_and_health() {
        // Missing controls cannot inherit Inventory's absent-is-clean rule;
        // LRU or mismatched shapes cannot masquerade as lossless counters.
        use bpf_map_type::*;
        let mut maps = native_maps(CounterMode::Counts);
        for name in [
            "STATS",
            "RV_COUNTS",
            "START",
            "COUNTER_HEALTH",
            "EVIDENCE",
            "OWNER_CTL",
            "COOKIE_CTL",
            "ROOT_CTL",
        ] {
            let removed = maps.remove(name).unwrap();
            let expected = match name {
                "STATS" => ReaderShapeCause::StatsMapMissing,
                "RV_COUNTS" => ReaderShapeCause::RvMapMissing,
                "START" => ReaderShapeCause::StartsMapMissing,
                "COUNTER_HEALTH" => ReaderShapeCause::HealthMapMissing,
                "EVIDENCE" => ReaderShapeCause::EvidenceMapMissing,
                "OWNER_CTL" => ReaderShapeCause::OwnerMapMissing,
                "COOKIE_CTL" => ReaderShapeCause::CookieMapMissing,
                _ => ReaderShapeCause::RootMapMissing,
            };
            assert_eq!(
                NativeSource::new(|name| maps.get(name), CounterMode::Counts).err(),
                Some(ReadStage::Shape(expected)),
                "missing {name}"
            );
            maps.insert(name, removed);
        }
        assert_eq!(
            NativeSource::new(|name| maps.get(name), CounterMode::Latency).err(),
            Some(ReadStage::Shape(ReaderShapeCause::StatsShape))
        );
        for (name, kind, key_bytes, value_bytes, capacity) in [
            ("STATS", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 40, 512),
            ("STATS", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 24, 511),
            ("RV_COUNTS", BPF_MAP_TYPE_LRU_PERCPU_HASH, 16, 8, 4096),
            ("RV_COUNTS", BPF_MAP_TYPE_PERCPU_HASH, 8, 8, 4096),
            ("RV_COUNTS", BPF_MAP_TYPE_PERCPU_HASH, 16, 8, 4095),
            ("START", BPF_MAP_TYPE_HASH, 16, 288, 16383),
            ("COUNTER_HEALTH", BPF_MAP_TYPE_ARRAY, 4, 8, 2),
            ("COUNTER_HEALTH", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
            ("EVIDENCE", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 8),
            ("OWNER_CTL", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
        ] {
            let previous = maps
                .insert(name, native_map(kind, key_bytes, value_bytes, capacity))
                .unwrap();
            let expected = match name {
                "STATS" => ReaderShapeCause::StatsShape,
                "RV_COUNTS" => ReaderShapeCause::RvShape,
                "START" => ReaderShapeCause::StartsShape,
                "COUNTER_HEALTH" => ReaderShapeCause::HealthShape,
                "EVIDENCE" => ReaderShapeCause::EvidenceShape,
                _ => ReaderShapeCause::OwnerShape,
            };
            assert_eq!(
                NativeSource::new(|name| maps.get(name), CounterMode::Counts).err(),
                Some(ReadStage::Shape(expected)),
                "wrong {name}"
            );
            maps.insert(name, previous);
        }
        // Banked timing reads share the legacy 24-byte aggregate template
        // (the fixture above): the typed view must accept it in every mode.
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            assert!(
                NativeSource::with_bounds(
                    |name| maps.get(name),
                    mode,
                    CounterMode::Counts,
                    4096,
                    16384,
                    None,
                )
                .is_ok(),
                "{mode:?} banked read over the legacy aggregate"
            );
        }
        // The aggregate shape check follows the template, not the mode.
        assert_eq!(
            NativeSource::with_bounds(
                |name| maps.get(name),
                CounterMode::Timestamps,
                CounterMode::Timestamps,
                4096,
                16384,
                None,
            )
            .err(),
            Some(ReadStage::Shape(ReaderShapeCause::StatsShape))
        );
        for (index, issue) in [
            (0, CounterIssue::ProducerSaturated),
            (1, CounterIssue::Contended),
        ] {
            PerCpuArray::<_, u64>::try_from(maps.get_mut("COUNTER_HEALTH").unwrap())
                .unwrap()
                .set(index, native_pair_values([0, 1], 0), 0)
                .unwrap();
            let pool = test_pool();
            let source = NativeSource::new(|name| maps.get(name), CounterMode::Counts).unwrap();
            let mut collector = CounterCollector::new(LIMITS, pool.reserver());
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Unavailable(issue)
            );
            PerCpuArray::<_, u64>::try_from(maps.get_mut("COUNTER_HEALTH").unwrap())
                .unwrap()
                .set(index, native_values(0, 0), 0)
                .unwrap();
            let source = NativeSource::new(|name| maps.get(name), CounterMode::Counts).unwrap();
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Unavailable(issue)
            );
            assert_eq!(
                collector.observe(acquire(
                    &source,
                    NonZeroU64::new(8).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::GenerationChanged {
                    previous: 7,
                    current: 8
                }
            );
        }
        for failure in 0..13 {
            let owner = ThreadOwnerControl {
                limit: 16448,
                poison: u64::from(failure == 0),
                admission_failures: u64::from(failure == 1),
                ..ThreadOwnerControl::default()
            };
            let cookie = ImageIdentityControl {
                limit: 262144,
                unavailable: u64::from(failure == 2),
                ..ImageIdentityControl::default()
            };
            let root = RootAffiliationControl {
                failure_flags: u64::from(failure == 3),
                ..RootAffiliationControl::default()
            };
            Array::<_, ThreadOwnerControl>::try_from(maps.get_mut("OWNER_CTL").unwrap())
                .unwrap()
                .set(0, owner, 0)
                .unwrap();
            Array::<_, ImageIdentityControl>::try_from(maps.get_mut("COOKIE_CTL").unwrap())
                .unwrap()
                .set(0, cookie, 0)
                .unwrap();
            Array::<_, RootAffiliationControl>::try_from(maps.get_mut("ROOT_CTL").unwrap())
                .unwrap()
                .set(0, root, 0)
                .unwrap();
            for index in 0..9 {
                PerCpuArray::<_, u64>::try_from(maps.get_mut("EVIDENCE").unwrap())
                    .unwrap()
                    .set(index, native_values(u64::from(failure == 4 + index), 0), 0)
                    .unwrap();
            }
            let pool = test_pool();
            let source = NativeSource::new(|name| maps.get(name), CounterMode::Counts).unwrap();
            assert_eq!(
                CounterCollector::new(LIMITS, pool.reserver()).observe(acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver()
                )),
                CounterObservation::Initial,
                "native control/evidence failure {failure} installs a baseline"
            );
        }
    }

    /// The native twin of the health/loss matrix: the same 9
    /// combinations through real BPF maps. Health and loss cells set
    /// in the kernel maps never corrupt the acquired rows; only the
    /// health arms latch.
    #[test]
    #[ignore = "requires an explicitly granted native map-only BPF lane; no attach/program load"]
    fn counter_native_health_loss_matrix_keeps_rows_through_acquire() {
        let mut maps = native_maps(CounterMode::Counts);
        let set_health =
            |maps: &mut std::collections::BTreeMap<&'static str, Map>, index: u32, failed: bool| {
                PerCpuArray::<_, u64>::try_from(maps.get_mut("COUNTER_HEALTH").unwrap())
                    .unwrap()
                    .set(index, native_pair_values([u64::from(failed), 0], 0), 0)
                    .unwrap();
            };
        let set_evidence =
            |maps: &mut std::collections::BTreeMap<&'static str, Map>, cell: u32, count: u64| {
                PerCpuArray::<_, u64>::try_from(maps.get_mut("EVIDENCE").unwrap())
                    .unwrap()
                    .set(cell, native_values(count, 0), 0)
                    .unwrap();
            };
        for (name, health, issue) in [
            ("clean", None, None),
            (
                "saturated",
                Some(0u32),
                Some(CounterIssue::ProducerSaturated),
            ),
            ("contended", Some(1u32), Some(CounterIssue::Contended)),
        ] {
            for (kernel, cell) in [
                ("clean", None),
                ("start", Some(EVIDENCE_START_INSERT_FAILURES)),
                ("rv", Some(EVIDENCE_RV_UPDATE_FAILURES)),
            ] {
                if let Some(index) = health {
                    set_health(&mut maps, index, true);
                }
                if let Some(cell) = cell {
                    set_evidence(&mut maps, cell, 1);
                }
                let pool = test_pool();
                let source = NativeSource::new(|name| maps.get(name), CounterMode::Counts).unwrap();
                let read = acquire(
                    &source,
                    NonZeroU64::new(7).unwrap(),
                    &plan(),
                    LIMITS,
                    &pool.reserver(),
                )
                .unwrap();
                assert!(
                    read.view().rows.is_ok(),
                    "native {name}/{kernel} must acquire rows"
                );
                let expected = match issue {
                    Some(issue) => CounterObservation::Unavailable(issue),
                    None => CounterObservation::Initial,
                };
                assert_eq!(
                    CounterCollector::new(LIMITS, pool.reserver()).observe(Ok(read)),
                    expected,
                    "native {name}/{kernel}"
                );
                if let Some(index) = health {
                    set_health(&mut maps, index, false);
                }
                if let Some(cell) = cell {
                    set_evidence(&mut maps, cell, 0);
                }
            }
        }
    }

    struct OwnedFixture(std::process::Child);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    impl OwnedFixture {
        fn token(&mut self, expected: &str) {
            use std::io::Read;
            use std::os::fd::AsRawFd;
            use std::time::{Duration, Instant};
            let deadline = Instant::now() + Duration::from_secs(5);
            let output = self.0.stdout.as_mut().unwrap();
            let mut line = Vec::new();
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "owned counter fixture barrier timed out"
                );
                let mut poll = libc::pollfd {
                    fd: output.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let millis = i32::try_from(remaining.as_millis().max(1)).unwrap();
                // SAFETY: one initialized pollfd is live for the finite call.
                let ready = unsafe { libc::poll(&mut poll, 1, millis) };
                if ready < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                assert!(ready > 0, "owned fixture did not reach its next barrier");
                let mut byte = [0u8; 1];
                output.read_exact(&mut byte).unwrap();
                if byte[0] == b'\n' {
                    break;
                }
                assert!(line.len() < 16, "fixture emits only finite protocol tokens");
                line.push(byte[0]);
            }
            assert_eq!(line, expected.as_bytes());
        }
        fn command(&mut self, byte: u8) {
            use std::io::Write;
            self.0.stdin.as_mut().unwrap().write_all(&[byte]).unwrap();
        }
    }

    fn old_return_survives_append_with_mode(mode: CounterMode) {
        use crate::attach::Scope;
        use crate::attach::counter_banks::{BankPublication, BankReservation};
        use std::io::Read;
        use std::path::{Path, PathBuf};
        use std::process::{Command, Stdio};

        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            "1",
            "actual counter objects are required"
        );
        let provider = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_BANK_FIXTURE_PROVIDER")
                .expect("prebuild tests/fixtures/counter-banks.c with -DCOUNTER_BANK_PROVIDER"),
        );
        let workload = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_BANK_FIXTURE_WORKLOAD")
                .expect("prebuild the same fixture's dlopen/pthread driver"),
        );
        let mut file = std::fs::File::open(&provider).unwrap();
        let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).unwrap();
        assert_eq!(elf.abi(), p11scope_manifest::elf::ElfAbi::Lp64);
        let old_offset = elf
            .defined_symbol("counter_bank_old")
            .unwrap()
            .unwrap()
            .file_offset;
        let hot_offset = elf
            .defined_symbol("counter_bank_hot")
            .unwrap()
            .unwrap()
            .file_offset;
        assert_ne!(old_offset, hot_offset);
        assert!(elf.is_executable_offset(old_offset) && elf.is_executable_offset(hot_offset));
        let mut provider_bytes = Vec::new();
        file.read_to_end(&mut provider_bytes).unwrap();
        use sha2::Digest;
        let digest: String = sha2::Sha256::digest(&provider_bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // Fixture-only explicit pin: real opened file/metadata/digest/ELF
        // offsets. This cell grants no discovery or semantic authority.
        let pins =
            crate::discovery::identity::test_fixture::real_scan_pin(&provider, None, 1, &digest);
        let object = pins.pinned().next().unwrap().id;
        use std::os::unix::fs::MetadataExt;
        let selected = file.metadata().unwrap();
        let pinned = pins.file_for(object).unwrap().metadata().unwrap();
        assert_eq!(
            (selected.dev(), selected.ino()),
            (pinned.dev(), pinned.ino())
        );
        let mut old = slot(0, 0);
        old.object = object;
        old.object_path = provider.to_string_lossy().into_owned();
        old.file_offset = old_offset;
        old.names = vec!["counter_bank_old".into()];
        let mut hot = old.clone();
        hot.index = 1;
        hot.file_offset = hot_offset;
        hot.names = vec!["counter_bank_hot".into()];
        let policy = crate::plan::AdmissionPolicy::counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        );
        let mut history = AttachPlan::from_slots_with_policy(vec![old.clone()], policy).unwrap();
        let grown = AttachPlan::from_slots_with_policy(vec![old, hot], policy).unwrap();

        let child = Command::new(&workload)
            .arg(&provider)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .die_with_parent()
            .spawn()
            .unwrap();
        let mut fixture = OwnedFixture(child);
        fixture.token("READY");
        let cpus = aya::util::nr_cpus().unwrap();
        let pool = SemanticResourcePool::reference_limit(512 * 1024 * 1024);
        let base = BankReservation {
            retained_bytes: 128 * 1024 * 1024,
            transient_bytes: 64 * 1024 * 1024,
            metadata_bytes: 32 * 1024 * 1024,
            file_descriptors: cpus.checked_mul(4).unwrap() + 512,
        };
        let stage = stage_envelope_for_range(
            mode,
            cpus,
            &grown.slots,
            provider_copy_charge(&pins, &grown.slots),
            false,
        );
        // Embedded bytes, never staged OUT_DIR files: privileged cells
        // also run from a delivered binary (CI shards, Fedora live
        // hosts), where the build directory does not exist.
        let bytes = crate::attach::counter_banks::counter_object_for_mode(mode);
        let mut session = Session::prepare_counter_banks(
            &Scope::Pid(fixture.0.id()),
            bytes,
            base,
            &pool.reserver(),
        )
        .unwrap();
        let limits = CounterLimits {
            rows: 2,
            rv_keys: 4,
        };
        let BankPublication::Published {
            transaction: old_transaction,
            extent,
        } = session.stage_counter_banks(&mut history, &pins, stage, &pool.reserver())
        else {
            panic!("first actual bank did not publish");
        };
        assert_eq!((extent.first, extent.end), (0, 1));
        assert_eq!(history.counter_consumed_end(), 1);
        let binding = session.counter_reader_binding().unwrap().unwrap();
        assert_eq!(binding.mode(), mode);
        assert_eq!(
            binding.generation(),
            session.counter_collection_generation()
        );
        assert_eq!(binding.logical_slots(), 8192);
        assert_eq!(binding.rv_keys(), 65536);
        assert_eq!(binding.start_rows(), 16384);
        assert_eq!(binding.possible_cpus(), cpus);
        assert!(read_bound(binding, &history, &pins, limits, &pool.reserver()).is_ok());
        let foreign = crate::discovery::identity::test_fixture::real_scan_pin(
            Path::new("/usr/bin/true"),
            None,
            1,
            "foreign-provider-content",
        );
        assert!(
            matches!(
                read_bound(
                    session.counter_reader_binding().unwrap().unwrap(),
                    &history,
                    &foreign,
                    limits,
                    &pool.reserver(),
                ),
                Err(ReadStage::BankRouting)
            ),
            "a present binding must still validate the actual provider plan"
        );
        let mut collector = CounterCollector::new(limits, pool.reserver());
        assert_eq!(
            collector.observe(read_banked(
                &session,
                &history,
                &pins,
                limits,
                &pool.reserver()
            )),
            CounterObservation::Initial
        );

        fixture.command(b'S');
        fixture.token("HELD");
        let starts: aya::maps::HashMap<_, StartKey, CallStart> =
            aya::maps::HashMap::try_from(session.ebpf.map("START").unwrap()).unwrap();
        let keys: Vec<_> = starts.keys().take(2).collect::<Result<_, _>>().unwrap();
        assert_eq!(
            keys.len(),
            1,
            "a genuine old START is held across publication"
        );
        assert_eq!(keys[0].slot, 0);
        let held = starts.get(&keys[0], 0).unwrap();
        assert_eq!(held.object_required, 0);
        if mode.has_timing() {
            assert_ne!(held.ts_ns, 0, "a timing START holds the entry clock");
        } else {
            assert_eq!(held.ts_ns, 0);
        }
        match collector.observe(read_banked(
            &session,
            &history,
            &pins,
            limits,
            &pool.reserver(),
        )) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!((deltas[0].entered, deltas[0].returned), (1, 0));
                assert_eq!(deltas[0].mode, mode);
                assert_eq!((deltas[0].total_ns, deltas[0].max_ns), (0, 0));
                assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 0);
            }
            other => panic!("actual held entry was not collected: {other:?}"),
        }
        let delta = history.extend_exact(grown).unwrap();
        assert_eq!(
            delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
            [1]
        );
        assert!(delta.replace.is_empty() && delta.retire.is_empty());
        let BankPublication::Published {
            transaction: new_transaction,
            extent,
        } = session.stage_counter_banks(&mut history, &pins, stage, &pool.reserver())
        else {
            panic!("actual append did not publish");
        };
        assert_eq!((extent.first, extent.end), (1, 2));
        assert_eq!(history.counter_consumed_end(), 2);
        assert!(new_transaction > old_transaction);
        fixture.command(b'H');
        fixture.token("HOT");
        let hot_max = match collector.observe(read_banked(
            &session,
            &history,
            &pins,
            limits,
            &pool.reserver(),
        )) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!((deltas[0].entered, deltas[0].returned), (0, 0));
                assert_eq!(deltas[0].mode, mode);
                assert_eq!((deltas[0].total_ns, deltas[0].max_ns), (0, 0));
                assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 0);
                assert_eq!(
                    (deltas[1].entered, deltas[1].returned, deltas[1].errors),
                    (1, 1, 1)
                );
                assert_eq!(deltas[1].rv_counts.get(&0x1_0000_0204), Some(&1));
                assert_eq!(deltas[1].mode, mode);
                assert_eq!(
                    deltas[1].total_ns, deltas[1].max_ns,
                    "a single completion carries one span"
                );
                if mode.has_histogram() {
                    assert_eq!(deltas[1].buckets.iter().sum::<u64>(), 1);
                } else {
                    assert_eq!(deltas[1].buckets.iter().sum::<u64>(), 0);
                }
                deltas[1].max_ns
            }
            other => panic!("actual new hot bank was not collected: {other:?}"),
        };
        fixture.command(b'R');
        fixture.token("DONE");
        assert!(fixture.0.wait().unwrap().success());
        let (old_total, old_max, old_buckets) = match collector.observe(read_banked(
            &session,
            &history,
            &pins,
            limits,
            &pool.reserver(),
        )) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!(
                    (deltas[0].entered, deltas[0].returned, deltas[0].errors),
                    (0, 1, 0)
                );
                assert_eq!(deltas[0].rv_counts.get(&0x204), Some(&1));
                assert_eq!(deltas[0].mode, mode);
                assert_eq!(
                    deltas[0].total_ns, deltas[0].max_ns,
                    "the held call contributes one span"
                );
                if mode.has_timing() {
                    assert!(
                        deltas[0].total_ns > 0 && deltas[0].max_ns > 0,
                        "the held call spans the append"
                    );
                } else {
                    assert_eq!((deltas[0].total_ns, deltas[0].max_ns), (0, 0));
                }
                let old_buckets = if mode.has_histogram() {
                    assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 1);
                    1
                } else {
                    assert_eq!(deltas[0].buckets.iter().sum::<u64>(), 0);
                    0
                };
                assert_eq!((deltas[1].entered, deltas[1].returned), (0, 0));
                assert_eq!(deltas[1].mode, mode);
                assert_eq!(deltas[1].total_ns, 0);
                assert_eq!(
                    deltas[1].max_ns, hot_max,
                    "the cumulative hot max survives the final observation"
                );
                assert_eq!(deltas[1].buckets.iter().sum::<u64>(), 0);
                (deltas[0].total_ns, deltas[0].max_ns, old_buckets)
            }
            other => panic!("old-bank return did not survive the new transaction: {other:?}"),
        };
        eprintln!(
            "{}_OLD_RETURN_SURVIVED total_ns={old_total} max_ns={old_max} buckets={old_buckets}",
            mode.name().to_uppercase(),
        );
        session.stop_gate().request_stop();
        session
            .detach_producers_driven(|| false, &mut Vec::new())
            .unwrap();
        assert!(session.producers_detached());
        assert!(session.stop_gate().quiescent());
        let starts: aya::maps::HashMap<_, StartKey, CallStart> =
            aya::maps::HashMap::try_from(session.ebpf.map("START").unwrap()).unwrap();
        assert!(starts.keys().next().is_none());
        let owner =
            Array::<_, ThreadOwnerControl>::try_from(session.ebpf.map("OWNER_CTL").unwrap())
                .unwrap()
                .get(&0, 0)
                .unwrap();
        assert_eq!(
            (owner.outstanding, owner.poison, owner.abandoned_start),
            (0, 0, 0)
        );
        // No quiet optional NULL is counted as settlement; the actual old
        // START, full64 RV, both return credits and native cleanup were read.
        drop(collector);
        drop(session);
        assert_eq!(
            pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH,
            "actual native owners and collected storage refund only after drop"
        );
    }

    #[test]
    #[ignore = "requires explicitly prebuilt LP64 counter-banks fixtures and authorized native attach"]
    fn counter_bank_session_old_return_survives_append_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_old_return_survives_append_lp64",
            );
            return;
        }
        old_return_survives_append_with_mode(CounterMode::Counts);
    }

    #[test]
    #[ignore = "requires explicitly prebuilt LP64 counter-banks fixtures, validated timestamps and latency format2 objects, and authorized native attach; runs a counts-null twin first"]
    fn counter_bank_session_timing_old_return_survives_append_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_timing_old_return_survives_append_lp64",
            );
            return;
        }
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            old_return_survives_append_with_mode(mode);
        }
    }

    const GROWTH_ENDPOINTS: usize = 8192;
    const GROWTH_RVS: [u64; 3] = [0, 0x204, 0x1_0000_0204];

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct GrowthLedgerRow {
        entered: u64,
        returned: u64,
        errors: u64,
        rvs: [u64; 3],
        other: u64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct GrowthHotRange {
        index: usize,
        first: u64,
        count: u64,
        completed: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct GrowthLedger {
        rows: Vec<GrowthLedgerRow>,
        hot: Option<GrowthHotRange>,
    }

    impl GrowthLedger {
        fn empty() -> Self {
            Self {
                rows: vec![GrowthLedgerRow::default(); GROWTH_ENDPOINTS],
                hot: None,
            }
        }

        fn call(&mut self, index: usize, rv: u64) {
            let row = &mut self.rows[index];
            row.entered += 1;
            row.returned += 1;
            row.errors += u64::from(rv != 0 && rv != 0x204);
            if let Some(kind) = GROWTH_RVS.iter().position(|&known| known == rv) {
                row.rvs[kind] += 1;
            } else {
                row.other += 1;
            }
        }

        fn totals(&self) -> [u64; 3] {
            self.rows.iter().fold([0u64; 3], |totals, row| {
                [
                    totals[0].checked_add(row.entered).unwrap(),
                    totals[1].checked_add(row.returned).unwrap(),
                    totals[2].checked_add(row.errors).unwrap(),
                ]
            })
        }

        fn rv_counts(&self, index: usize) -> BTreeMap<u64, u64> {
            let row = self.rows[index];
            let mut result: BTreeMap<_, _> = GROWTH_RVS
                .into_iter()
                .zip(row.rvs)
                .filter(|(_, count)| *count != 0)
                .collect();
            if let Some(hot) = self.hot.filter(|hot| hot.index == index) {
                assert_eq!(hot.count, hot.completed);
                assert_eq!(row.other, hot.completed);
                for ordinal in 0..hot.completed {
                    let rv = hot.first.checked_add(ordinal).unwrap();
                    assert!(!GROWTH_RVS.contains(&rv));
                    assert!(result.insert(rv, 1).is_none());
                }
            } else {
                assert_eq!(row.other, 0);
            }
            result
        }
    }

    /// Bank RV pool the growth object publishes: mirrors
    /// `COUNTER_RV_KEY_POOL` and the `("RV_COUNTS", (5, 16, 8, 65536,
    /// 0))` object shape the attach tests pin. Sequential inserts land
    /// the first pool keys; every later distinct key fails per item.
    const GROWTH_RV_POOL: u64 = 65536;

    /// Distinct (slot, return-value) bank keys the driver ledger claims:
    /// every nonzero known-kind bucket plus every completed hot-range
    /// value. Reuses `rv_counts`, so a miscounted ledger fails here
    /// rather than in the kernel comparison.
    fn growth_distinct_rv_keys(ledger: &GrowthLedger) -> u64 {
        (0..ledger.rows.len())
            .map(|index| ledger.rv_counts(index).len() as u64)
            .sum()
    }

    /// The RV keys a lossy read reports for one row: the full ledger
    /// map while the pool still fits every distinct key, otherwise the
    /// map minus the hot-range tail the full pool refused. Inserts are
    /// sequential and the pool never evicts, so the landed hot keys are
    /// exactly the range head; every other pair landed before the hot
    /// range ran (RUN/STEP kinds) or reuses a landed key.
    fn growth_reported_rv_counts(ledger: &GrowthLedger, index: usize) -> BTreeMap<u64, u64> {
        let full = ledger.rv_counts(index);
        let Some(hot) = ledger.hot.filter(|hot| hot.index == index) else {
            return full;
        };
        let distinct = growth_distinct_rv_keys(ledger);
        if distinct <= GROWTH_RV_POOL {
            return full;
        }
        let nonhot = distinct - hot.completed;
        assert!(nonhot < GROWTH_RV_POOL, "pre-hot keys fit the RV pool");
        let landed_hot = GROWTH_RV_POOL - nonhot;
        let head_end = hot.first.checked_add(landed_hot).unwrap();
        assert!(
            head_end <= hot.first.checked_add(hot.completed).unwrap(),
            "the landed head stays inside the hot range"
        );
        full.into_iter().filter(|(rv, _)| *rv < head_end).collect()
    }

    #[test]
    fn growth_rv_pool_accounting_derives_failures_from_ledger() {
        let mut ledger = GrowthLedger::empty();
        for index in 0..GROWTH_ENDPOINTS {
            ledger.call(index, GROWTH_RVS[index % 3]);
        }
        assert_eq!(growth_distinct_rv_keys(&ledger), 8192);
        assert_eq!(growth_reported_rv_counts(&ledger, 0).len(), 1);
        let first = 0x2_0000_0000u64;
        for rv in first..first + 65537 {
            ledger.call(GROWTH_ENDPOINTS - 1, rv);
        }
        ledger.hot = Some(GrowthHotRange {
            index: GROWTH_ENDPOINTS - 1,
            first,
            count: 65537,
            completed: 65537,
        });
        assert_eq!(growth_distinct_rv_keys(&ledger), 8192 + 65537);
        let reported = growth_reported_rv_counts(&ledger, GROWTH_ENDPOINTS - 1);
        assert_eq!(reported.len() as u64, GROWTH_RV_POOL - 8191);
        assert!(reported.contains_key(&first));
        assert!(!reported.contains_key(&(first + 65536)));
        assert!(reported.contains_key(&GROWTH_RVS[(GROWTH_ENDPOINTS - 1) % 3]));
        assert_eq!(growth_reported_rv_counts(&ledger, 0), ledger.rv_counts(0));
    }

    // Reuse the existing five-second barrier budget for a WHOLE command or
    // ledger and child exit. Producer close shares the original case budget.
    const GROWTH_OPERATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
    const GROWTH_CASE_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);
    // Singles teardown closes every link serially (about 50 ms each on the
    // 6.6 guest and the 7.0 host): correct and finite, not fast. Its case
    // budget adds a per-link close allowance at twice that rate.
    const GROWTH_SINGLES_CLOSE_PER_LINK: std::time::Duration =
        std::time::Duration::from_millis(100);

    fn growth_reap_until(
        child: &mut std::process::Child,
        deadline: std::time::Instant,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(Some(status)),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
                Ok(None) => {}
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
        }
    }

    /// Lowest soft RLIMIT_NOFILE a growth run stages under: two retained
    /// links per endpoint, plus one worst fresh-extent charge and slack for
    /// session maps, fixtures and pipes. Small hosts (soft 1024) refuse the
    /// first 512-endpoint stage without it (1026 > 1024); the product check
    /// is correct, so the cell provides the OS budget it stages against.
    fn growth_fd_soft_floor(final_count: usize) -> u64 {
        // Two retained links per endpoint, plus one worst fresh-extent
        // charge (512 endpoints: 512 * 2 links + 1 bank + 1 transient) and
        // slack for session maps, fixtures and pipes.
        (2 * final_count as u64) + 4096
    }

    fn ensure_fd_budget_with(
        need: u64,
        get: impl FnOnce() -> std::io::Result<(u64, u64)>,
        set: impl FnOnce(u64, u64) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let (soft, hard) = get()?;
        if soft >= need {
            return Ok(());
        }
        if hard >= need {
            return set(need, hard);
        }
        set(need, need)
    }

    // rlim_t is 32-bit on ia32, so the u64 cast is needed off LP64.
    #[allow(clippy::unnecessary_cast)]
    fn ensure_growth_fd_budget(final_count: usize) -> crate::test_support::isolation::FdLimitGuard {
        let need = growth_fd_soft_floor(final_count);
        crate::test_support::isolation::FdLimitGuard::raise_soft_to_at_least(need as libc::rlim_t)
    }

    struct GrowthDriver {
        child: std::process::Child,
        output: std::process::ChildStdout,
        buffered: std::collections::VecDeque<u8>,
        operation_deadline: std::time::Instant,
    }

    impl Drop for GrowthDriver {
        fn drop(&mut self) {
            let pid = self.child.id();
            let cleanup = match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    let _ = self.child.kill();
                    growth_reap_until(
                        &mut self.child,
                        std::time::Instant::now() + GROWTH_OPERATION_BUDGET,
                    )
                }
                Err(error) => Err(error),
            };
            if !matches!(cleanup, Ok(Some(_))) {
                eprintln!(
                    "owned Counts growth fixture PID {pid} remains pending after bounded kill/reap; cleanup unproved: {cleanup:?}"
                );
                if !std::thread::panicking() {
                    panic!("owned Counts growth fixture PID {pid} cleanup unproved");
                }
            }
        }
    }

    impl GrowthDriver {
        fn spawn(workload: &std::path::Path, provider: &std::path::Path) -> Self {
            use std::process::{Command, Stdio};
            let child = Command::new(workload)
                .arg(provider)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .die_with_parent()
                .spawn()
                .unwrap();
            Self::from_child(child)
        }

        fn from_child(mut child: std::process::Child) -> Self {
            let output = child.stdout.take().unwrap();
            let mut fixture = Self {
                child,
                output,
                buffered: std::collections::VecDeque::new(),
                operation_deadline: std::time::Instant::now() + GROWTH_OPERATION_BUDGET,
            };
            fixture.expect("READY 1 8192");
            fixture
        }

        fn wait_after_done(&mut self) {
            let pid = self.child.id();
            let status = growth_reap_until(
                &mut self.child,
                std::time::Instant::now() + GROWTH_OPERATION_BUDGET,
            )
            .unwrap_or_else(|error| {
                panic!("owned fixture PID {pid} exit read failed; cleanup unproved: {error}")
            })
            .unwrap_or_else(|| {
                panic!("owned fixture PID {pid} failed to exit after DONE; cleanup unproved")
            });
            assert!(
                status.success(),
                "owned fixture PID {pid} failed after DONE: {status}"
            );
        }

        fn line(&mut self) -> String {
            use std::io::Read;
            use std::os::fd::AsRawFd;
            let mut line = Vec::new();
            loop {
                let remaining = self
                    .operation_deadline
                    .saturating_duration_since(std::time::Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "owned growth fixture whole-operation deadline expired"
                );
                if let Some(byte) = self.buffered.pop_front() {
                    if byte == b'\n' {
                        return String::from_utf8(line).unwrap();
                    }
                    assert!(byte != 0 && byte != b'\r' && line.len() < 256);
                    line.push(byte);
                    continue;
                }
                let mut poll = libc::pollfd {
                    fd: self.output.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one initialized pollfd is live throughout this bounded call.
                let ready = unsafe {
                    libc::poll(
                        &mut poll,
                        1,
                        i32::try_from(remaining.as_millis().max(1)).unwrap(),
                    )
                };
                if ready < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                assert!(
                    ready > 0,
                    "owned growth fixture did not reach its next barrier"
                );
                let mut chunk = [0u8; 4096];
                match self.output.read(&mut chunk) {
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    result => {
                        let count = result.unwrap();
                        assert!(
                            count != 0,
                            "owned growth fixture exited before its next barrier"
                        );
                        self.buffered.extend(&chunk[..count]);
                    }
                }
            }
        }

        fn expect(&mut self, expected: &str) {
            assert_eq!(self.line(), expected);
        }

        fn command(&mut self, command: &str) {
            use std::io::Write;
            assert!(command.is_ascii() && command.len() < 79 && !command.contains('\n'));
            self.operation_deadline = std::time::Instant::now() + GROWTH_OPERATION_BUDGET;
            writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
        }

        fn ledger(&mut self) -> GrowthLedger {
            self.command("LEDGER");
            self.expect("LEDGER_BEGIN 8192");
            let mut ledger = GrowthLedger::empty();
            for (index, row) in ledger.rows.iter_mut().enumerate() {
                let line = self.line();
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                assert_eq!(fields.len(), 9);
                assert_eq!(fields[0], "ROW");
                let values: Vec<u64> = fields[1..].iter().map(|s| s.parse().unwrap()).collect();
                assert_eq!(values[0], index as u64);
                *row = GrowthLedgerRow {
                    entered: values[1],
                    returned: values[2],
                    errors: values[3],
                    rvs: [values[4], values[5], values[6]],
                    other: values[7],
                };
            }
            let mut line = self.line();
            if line.starts_with("HOT_RV_LEDGER ") {
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                assert_eq!(fields.len(), 5);
                ledger.hot = Some(GrowthHotRange {
                    index: fields[1].parse().unwrap(),
                    first: u64::from_str_radix(fields[2], 16).unwrap(),
                    count: fields[3].parse().unwrap(),
                    completed: fields[4].parse().unwrap(),
                });
                line = self.line();
            }
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[0], "LEDGER_END");
            let totals: Vec<u64> = fields[1..].iter().map(|s| s.parse().unwrap()).collect();
            assert_eq!(totals, ledger.totals());
            ledger
        }
    }

    // Native invocation also requires an outer exact-test 60s deadline and
    // owned-child kill/reap on failure. Native FD teardown can outlast this
    // helper's failure. An outer timeout is FAIL / cleanup unproved, never
    // successful qualification or permission to retry.
    fn assert_native_growth_backend(
        session: &Session,
        backend: crate::attach::AttachBackend,
        static_attached: bool,
    ) {
        if backend != crate::attach::AttachBackend::Multi {
            return;
        }
        let evidence = session.attach_backend_evidence();
        assert_eq!(evidence.selection, "multi");
        assert!(evidence.fallback.is_none());
        assert_eq!(evidence.scope_filter, Some("kernel-pid+bpf"));
        assert_eq!(session.static_multi_attached(), static_attached);
    }

    /// Headroom above the estimated staged requirement on each byte leg
    /// of the counter stage envelope. The estimate already runs the real
    /// accounting; this covers bound slack and future drift.
    const STAGE_HEADROOM: usize = 32 * 1024 * 1024;

    /// Cell slot-shape mirror for envelope tests: one provider object, a
    /// provider-length path, one caller-named symbol per slot, like the
    /// growth and old-return cells build. Identity still comes from pins.
    fn envelope_shape_slots(
        count: usize,
        name: impl Fn(usize) -> String,
    ) -> (
        tempfile::TempDir,
        crate::discovery::identity::PinnedObjects,
        Vec<Slot>,
    ) {
        use crate::discovery::identity::test_fixture::real_scan_pin;
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("counter-growth-provider.so");
        let bytes = b"counter growth provider fixture";
        std::fs::write(&path, bytes).unwrap();
        let digest = p11scope_manifest::identity::hex(&sha2::Sha256::digest(bytes));
        let pins = real_scan_pin(&path, None, 1, &digest);
        let object = pins.pinned().next().unwrap().id;
        // Same length as the cell provider paths, so the per-slot path
        // charge matches the cells' class.
        let object_path =
            "/home/user/.cache/p11scope-vng/a2dev-ba4a/cells/counter-growth-provider.so".to_owned();
        assert_eq!(object_path.len(), 74);
        let slots = (0..count)
            .map(|i| {
                let mut target = slot(i as u32, 0);
                target.object = object;
                target.object_path = object_path.clone();
                target.file_offset = 0x80 + 16 * i as u64;
                target.names = vec![name(i)];
                target.aliased = false;
                target
            })
            .collect();
        (dir, pins, slots)
    }

    /// The same provider-copy charge `NativeIo` levies, summed over slots.
    fn provider_copy_charge(
        pins: &crate::discovery::identity::PinnedObjects,
        slots: &[Slot],
    ) -> usize {
        slots
            .iter()
            .try_fold(0usize, |bytes, slot| {
                bytes.checked_add(
                    pins.retained_target_copy_allocation_charge(slot.object)?
                        .checked_mul(4)?,
                )
            })
            .expect("fixture provider charges fit")
    }

    /// The counter cells' stage envelope: the estimated staged requirement
    /// over the whole endpoint range — which dominates every smaller stage
    /// by construction — plus headroom on each byte leg. The estimator
    /// inputs dominate production: every spanned bank, twice the staged
    /// positions capacity, the full provider-copy sum, and (Multi) twice
    /// the endpoint count for links. FDs need no headroom: the whole-range
    /// fresh extent already dominates every stage's charge.
    fn stage_envelope_for_range(
        mode: CounterMode,
        cpus: usize,
        slots: &[Slot],
        provider_copies: usize,
        multi: bool,
    ) -> crate::attach::counter_banks::BankReservation {
        use crate::attach::counter_banks::estimate_counter_stage_reservation;
        let bound = slots.len();
        let required = estimate_counter_stage_reservation(
            mode,
            16,
            512,
            slots,
            0,
            bound as u32,
            2 * bound,
            cpus,
            bound.div_ceil(512),
            provider_copies,
            multi.then_some((2 * bound, 2 * bound)),
        )
        .expect("stage envelope inputs are finite");
        crate::attach::counter_banks::BankReservation {
            retained_bytes: required
                .retained_bytes
                .checked_add(STAGE_HEADROOM)
                .expect("retained stage envelope fits"),
            transient_bytes: required
                .transient_bytes
                .checked_add(STAGE_HEADROOM)
                .expect("transient stage envelope fits"),
            metadata_bytes: required
                .metadata_bytes
                .checked_add(STAGE_HEADROOM)
                .expect("metadata stage envelope fits"),
            file_descriptors: required.file_descriptors,
        }
    }

    #[test]
    fn growth_stage_envelope_covers_real_staged_requirements() {
        use crate::attach::counter_banks::estimate_counter_stage_reservation;
        let (_dir, pins, slots) = envelope_shape_slots(GROWTH_ENDPOINTS, |i| {
            format!("counter_bank_growth_e{i:04x}")
        });
        let provider_all = provider_copy_charge(&pins, &slots);
        // The cells' three true stages: slots staged, fresh extent,
        // pre-stage positions capacity, fresh banks, and (Multi) pre-stage
        // link length/capacity by construction.
        let stages = [
            (512usize, 0u32, 512u32, 0usize, 1usize, (0usize, 0usize)),
            (513, 512, 513, 512, 1, (1024, 1024)),
            (8192, 513, 8192, 513, 14, (1026, 1026)),
        ];
        let mut failures = Vec::new();
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            for cpus in [12usize, 256] {
                for multi in [false, true] {
                    let envelope =
                        stage_envelope_for_range(mode, cpus, &slots, provider_all, multi);
                    for (all, first, end, old_capacity, new_banks, links) in stages {
                        let required = estimate_counter_stage_reservation(
                            mode,
                            16,
                            512,
                            &slots[..all],
                            first,
                            end,
                            old_capacity,
                            cpus,
                            new_banks,
                            provider_copy_charge(&pins, &slots[first as usize..end as usize]),
                            multi.then_some(links),
                        )
                        .unwrap();
                        let context =
                            format!("growth {mode:?} P={cpus} multi={multi} stage {first}..{end}");
                        for (field, have, need) in [
                            ("retained", envelope.retained_bytes, required.retained_bytes),
                            (
                                "transient",
                                envelope.transient_bytes,
                                required.transient_bytes,
                            ),
                            ("metadata", envelope.metadata_bytes, required.metadata_bytes),
                            ("fds", envelope.file_descriptors, required.file_descriptors),
                        ] {
                            if have < need {
                                failures.push(format!("{context}: {field} {have} < {need}"));
                            }
                        }
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "stage envelope shortfalls:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn old_return_stage_envelope_covers_real_staged_requirements() {
        use crate::attach::counter_banks::estimate_counter_stage_reservation;
        let (_dir, pins, slots) = envelope_shape_slots(2, |i| {
            ["counter_bank_old", "counter_bank_hot"][i].to_owned()
        });
        let provider_all = provider_copy_charge(&pins, &slots);
        let stages = [(1usize, 0u32, 1u32, 0usize, 1usize), (2, 1, 2, 1, 0)];
        let mut failures = Vec::new();
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            for cpus in [12usize, 256] {
                let envelope = stage_envelope_for_range(mode, cpus, &slots, provider_all, false);
                for (all, first, end, old_capacity, new_banks) in stages {
                    let required = estimate_counter_stage_reservation(
                        mode,
                        16,
                        512,
                        &slots[..all],
                        first,
                        end,
                        old_capacity,
                        cpus,
                        new_banks,
                        provider_copy_charge(&pins, &slots[first as usize..end as usize]),
                        None,
                    )
                    .unwrap();
                    let context = format!("old-return {mode:?} P={cpus} stage {first}..{end}");
                    for (field, have, need) in [
                        ("retained", envelope.retained_bytes, required.retained_bytes),
                        (
                            "transient",
                            envelope.transient_bytes,
                            required.transient_bytes,
                        ),
                        ("metadata", envelope.metadata_bytes, required.metadata_bytes),
                        ("fds", envelope.file_descriptors, required.file_descriptors),
                    ] {
                        if have < need {
                            failures.push(format!("{context}: {field} {have} < {need}"));
                        }
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "stage envelope shortfalls:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn stage_reservation_check_refuses_below_requirement() {
        use crate::attach::counter_banks::{
            BankRefusal, BankReservation, check_counter_stage_reservation,
            estimate_counter_stage_reservation,
        };
        let (_dir, pins, slots) = envelope_shape_slots(GROWTH_ENDPOINTS, |i| {
            format!("counter_bank_growth_e{i:04x}")
        });
        // A real requirement (the first RED row: counts at P=12, final growth stage).
        let required = estimate_counter_stage_reservation(
            CounterMode::Counts,
            16,
            512,
            &slots,
            513,
            8192,
            513,
            12,
            14,
            provider_copy_charge(&pins, &slots[513..]),
            None,
        )
        .unwrap();
        let need = (
            required.retained_bytes,
            required.transient_bytes,
            required.metadata_bytes,
            required.file_descriptors,
        );
        assert!(
            need.0 > 0 && need.1 > 0 && need.2 > 0 && need.3 > 0,
            "the twin needs a nonzero requirement: {need:?}"
        );
        assert!(
            check_counter_stage_reservation(required, need).is_ok(),
            "exact fit admits"
        );
        for (field, short) in [
            (
                "retained",
                BankReservation {
                    retained_bytes: need.0 - 1,
                    ..required
                },
            ),
            (
                "transient",
                BankReservation {
                    transient_bytes: need.1 - 1,
                    ..required
                },
            ),
            (
                "metadata",
                BankReservation {
                    metadata_bytes: need.2 - 1,
                    ..required
                },
            ),
            (
                "file descriptors",
                BankReservation {
                    file_descriptors: need.3 - 1,
                    ..required
                },
            ),
        ] {
            assert_eq!(
                check_counter_stage_reservation(short, need),
                Err(BankRefusal::Budget),
                "{field} minus one refuses"
            );
        }
    }

    /// Assert the staged extent published. A mismatch names the actual
    /// publication (variant, extent, refusal) instead of failing silent.
    fn assert_growth_published(
        publication: crate::attach::counter_banks::BankPublication,
        first: u32,
        end: u32,
    ) {
        use crate::attach::counter_banks::{BankExtent, BankPublication};
        assert!(
            matches!(publication, BankPublication::Published { extent, .. } if extent == BankExtent { first, end }),
            "growth publication for {first}..{end}: {publication:?}"
        );
    }

    #[test]
    fn growth_publication_mismatch_names_variant_extent_and_refusal() {
        use crate::attach::counter_banks::{BankExtent, BankPublication, BankRefusal};
        let mismatches: [(BankPublication, &[&str]); 3] = [
            (
                BankPublication::RolledBack {
                    transaction: 7,
                    extent: BankExtent {
                        first: 513,
                        end: 8192,
                    },
                    reason: BankRefusal::Budget,
                },
                &["RolledBack", "513", "8192", "Budget"],
            ),
            (
                BankPublication::Refused(BankRefusal::Budget),
                &["Refused", "Budget"],
            ),
            (
                BankPublication::Published {
                    transaction: 7,
                    extent: BankExtent { first: 0, end: 512 },
                },
                &["Published", "512"],
            ),
        ];
        for (publication, expected) in mismatches {
            let message = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_growth_published(publication, 513, 8192);
            }))
            .expect_err("a mismatched publication must panic");
            let text = message
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| message.downcast_ref::<&str>().map(|text| text.to_string()))
                .expect("panic carries its message");
            for word in expected {
                assert!(text.contains(word), "mismatch message names {word}: {text}");
            }
        }
        assert_growth_published(
            BankPublication::Published {
                transaction: 7,
                extent: BankExtent {
                    first: 513,
                    end: 8192,
                },
            },
            513,
            8192,
        );
    }

    #[test]
    fn counter_growth_refusal_text_renders_endpoint_ceiling_in_plain_words() {
        use crate::attach::counter_banks::{BankPublication, BankRefusal};
        use crate::discovery::engine::counter_growth_refusal_text;
        // The over-ceiling growth refusal carries the requested and ceiling
        // counts; the user sees plain words with the numbers, never the
        // Debug token.
        let ceiling = BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "counter endpoints",
            needed: 8193,
            available: 8192,
        });
        assert_eq!(
            counter_growth_refusal_text(&ceiling, None),
            "8193 endpoints exceed the 8192 counter ceiling"
        );
        assert_eq!(
            counter_growth_refusal_text(
                &ceiling,
                Some("counter plan budget differs from the staged budget")
            ),
            "8193 endpoints exceed the 8192 counter ceiling \
             (counter plan budget differs from the staged budget)"
        );
        // Every other refusal keeps its exact historical token text.
        let memory = BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "counter-memory-limit",
            needed: 1,
            available: 0,
        });
        assert_eq!(
            counter_growth_refusal_text(&memory, None),
            format!("{memory:?}")
        );
        let topology = BankPublication::Refused(BankRefusal::Topology);
        assert_eq!(
            counter_growth_refusal_text(&topology, Some("counter pinned provider changed")),
            "Refused(Topology) (counter pinned provider changed)"
        );
    }

    #[test]
    fn counter_staging_refusal_text_renders_endpoint_ceiling_in_plain_words() {
        use crate::attach::counter_banks::{BankPublication, BankRefusal};
        use crate::discovery::engine::counter_staging_refusal_text;
        // The over-ceiling initial-staging refusal carries the requested
        // and ceiling counts; the user sees plain words with the numbers
        // behind the staging prefix, never the Debug token.
        let ceiling = BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "counter endpoints",
            needed: 8193,
            available: 8192,
        });
        assert_eq!(
            counter_staging_refusal_text(&ceiling, None),
            "counter bank staging refused: 8193 endpoints exceed the 8192 counter ceiling"
        );
        assert_eq!(
            counter_staging_refusal_text(
                &ceiling,
                Some("counter plan budget differs from the staged budget")
            ),
            "counter bank staging refused: 8193 endpoints exceed the 8192 counter ceiling \
             (counter plan budget differs from the staged budget)"
        );
        // Every other refusal keeps its exact historical token text.
        let memory = BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "counter-memory-limit",
            needed: 1,
            available: 0,
        });
        assert_eq!(
            counter_staging_refusal_text(&memory, None),
            format!("counter bank staging refused: {memory:?}")
        );
        let topology = BankPublication::Refused(BankRefusal::Topology);
        assert_eq!(
            counter_staging_refusal_text(&topology, Some("counter pinned provider changed")),
            "counter bank staging refused: Refused(Topology) (counter pinned provider changed)"
        );
    }

    #[test]
    fn counter_terminal_transient_matches_reader() {
        use crate::attach::counter_banks::counter_read_transient_bytes;
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            for cpus in [1usize, 2, 12, 256] {
                for (rv_keys, logical_slots, row_count) in
                    [(12usize, 8192usize, 512usize), (65536, 8192, 8192)]
                {
                    let expected = transient_bytes(mode, cpus, rv_keys)
                        .and_then(|n| n.checked_add(logical_slots))
                        .and_then(|n| {
                            n.checked_add(
                                row_count.checked_mul(size_of::<crate::plan::AttachKey>())?,
                            )
                        })
                        .and_then(|n| n.checked_add(2 * OWNED_ALLOCATION_PADDING))
                        .unwrap();
                    assert_eq!(
                        counter_read_transient_bytes(mode, cpus, rv_keys, logical_slots, row_count)
                            .unwrap(),
                        expected,
                        "{mode:?} P={cpus} rv={rv_keys} rows={row_count}"
                    );
                }
            }
        }
    }

    #[test]
    fn counter_terminal_storage_dominates_read_reservation() {
        use crate::attach::counter_banks::counter_read_storage_bytes;
        use crate::metrics::counter_collector::CounterRow;
        assert!(
            size_of::<CounterRow>() <= 1024,
            "the per-row bound must dominate CounterRow"
        );
        for (rows, rv_keys) in [(2usize, 4usize), (512, 12), (8192, 65536)] {
            let pool = test_pool();
            let baseline = pool.snapshot().charged_bytes;
            let storage = ReadReservation::reserve(rows, rv_keys, &pool.reserver()).unwrap();
            let actual = pool.snapshot().charged_bytes - baseline;
            drop(storage);
            let bound = counter_read_storage_bytes(rows, rv_keys).unwrap();
            assert!(
                bound >= actual,
                "storage bound {bound} must dominate actual {actual} for {rows} rows {rv_keys} RVs"
            );
        }
    }

    #[test]
    fn counter_rv_exhaustion_is_lower_bound_and_keeps_endpoint_counts() {
        use crate::attach::counter_banks::BANK_RV_FAULT;
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        assert_eq!(snapshot.original_indices(), [0, 2]);
        let mut first = Scripted::sample(CounterMode::Counts, false);
        let last_stats = first.stats.remove(&1).unwrap();
        first.stats.insert(2, last_stats);
        first.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
        // The kernel always sets the RV bit together with its loss cell;
        // no test models one without the other.
        first.fault_bits = BANK_RV_FAULT;
        first.kernel.rv_update_failures = 1;
        first.published = Some(snapshot);
        let limits = CounterLimits {
            rows: 3,
            rv_keys: 12,
        };
        let generation = NonZeroU64::new(41).unwrap();
        assert!(
            first.rv_exhausted().unwrap(),
            "the RV fault marks a lower bound"
        );
        let read = acquire(&first, generation, &history, limits, &pool.reserver()).unwrap();
        let rows = read.view().rows.unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| (
                    row.view().slot,
                    row.view().entered,
                    row.view().returned,
                    row.view().errors
                ))
                .collect::<Vec<_>>(),
            [(0, 3, 5, 1), (2, 1, 1, 0)],
            "entered/returned/errors stay exact under RV exhaustion"
        );
        assert_eq!(rows[0].view().rv_counts.get(&HIGH_RV), Some(&1));
        assert_eq!(rows[1].view().rv_counts.get(&0x1_0000_0204), Some(&1));
        let mut collector = CounterCollector::new(limits, pool.reserver());
        assert_eq!(collector.observe(Ok(read)), CounterObservation::Initial);
        let (_dir2, history2, snapshot2, _) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        assert_eq!(history2.slots.len(), history.slots.len());
        let mut second = Scripted::sample(CounterMode::Counts, true);
        let last_stats = second.stats.remove(&1).unwrap();
        second.stats.insert(2, last_stats);
        second.rvs.push((key(2, 0x1_0000_0204), [2, 0]));
        second.fault_bits = BANK_RV_FAULT;
        second.kernel.rv_update_failures = 1;
        second.published = Some(snapshot2);
        assert!(second.rv_exhausted().unwrap());
        let read2 = acquire(&second, generation, &history, limits, &pool.reserver()).unwrap();
        let rows2 = read2.view().rows.unwrap();
        assert_eq!(
            rows2
                .iter()
                .map(|row| (row.view().slot, row.view().entered, row.view().returned))
                .collect::<Vec<_>>(),
            [(0, 8, 9), (2, 2, 2)],
            "existing keys keep counting"
        );
        assert_eq!(rows2[0].view().rv_counts.get(&HIGH_RV), Some(&2));
        match collector.observe(Ok(read2)) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!((deltas[0].entered, deltas[0].returned), (5, 4));
                assert_eq!(deltas[0].rv_counts.get(&HIGH_RV), Some(&1));
            }
            other => panic!("exhaustion must not stop existing keys: {other:?}"),
        }
    }

    #[test]
    fn counter_rv_exhaustion_publishes_a_named_lower_bound() {
        use crate::attach::counter_banks::BANK_RV_FAULT;
        let limits = CounterLimits {
            rows: 3,
            rv_keys: 12,
        };
        let generation = NonZeroU64::new(41).unwrap();
        let (_dir, history, snapshot, pool) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut source = Scripted::sample(CounterMode::Counts, false);
        let last_stats = source.stats.remove(&1).unwrap();
        source.stats.insert(2, last_stats);
        source.fault_bits = BANK_RV_FAULT;
        source.kernel.rv_update_failures = 1;
        source.published = Some(snapshot);
        let read = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
        assert!(
            read.view().rows.is_ok(),
            "rows stay readable under RV exhaustion"
        );
        assert!(
            read.view().rv_lower_bound,
            "an RV-only fault must publish the RV table as a lower bound"
        );
        let (_dir2, history2, snapshot2, _) =
            crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
        let mut clean = Scripted::sample(CounterMode::Counts, false);
        let last_stats = clean.stats.remove(&1).unwrap();
        clean.stats.insert(2, last_stats);
        clean.published = Some(snapshot2);
        let read = acquire(&clean, generation, &history2, limits, &pool.reserver()).unwrap();
        assert!(read.view().rows.is_ok());
        assert!(
            !read.view().rv_lower_bound,
            "a read without an RV fault is not a lower bound"
        );
    }

    #[test]
    fn bank_fault_issue_matches_the_fault_bit_table() {
        use crate::attach::counter_banks::{
            BANK_ROUTE_FAULT, BANK_RV_FAULT, BANK_SCOPE_FAULT, BANK_START_FAULT, BankReadStatus,
        };
        // The ABI bit values the table below pins by literal position.
        assert_eq!(
            (
                BANK_ROUTE_FAULT,
                BANK_START_FAULT,
                BANK_RV_FAULT,
                BANK_SCOPE_FAULT
            ),
            (1, 2, 4, 8)
        );
        // Literal nibble rule: only bit 0 fails on a healthy route; bits
        // 1-3 are the retired start bit, the RV lower bound and the
        // retired scope bit. Any higher bit is an ABI mismatch and fails.
        let healthy = |bits: u64| {
            if bits & 1 != 0 || bits & !0xF != 0 {
                Some(CounterIssue::BankRouting)
            } else {
                None
            }
        };
        for (name, status) in [
            ("healthy", BankReadStatus::Healthy),
            ("routing", BankReadStatus::Routing),
            ("quarantined", BankReadStatus::Quarantined),
        ] {
            for bits in 0..16u64 {
                let expected = match status {
                    BankReadStatus::Healthy => healthy(bits),
                    BankReadStatus::Routing => Some(CounterIssue::BankRouting),
                    BankReadStatus::Quarantined => Some(CounterIssue::BankQuarantined),
                };
                assert_eq!(
                    super::bank_fault_issue(status, bits),
                    expected,
                    "{name} bits {bits:#x}"
                );
            }
            for bits in [1u64 << 4, 1u64 << 63] {
                let expected = match status {
                    BankReadStatus::Healthy => Some(CounterIssue::BankRouting),
                    BankReadStatus::Routing => Some(CounterIssue::BankRouting),
                    BankReadStatus::Quarantined => Some(CounterIssue::BankQuarantined),
                };
                assert_eq!(
                    super::bank_fault_issue(status, bits),
                    expected,
                    "{name} bits {bits:#x}"
                );
            }
        }
    }

    #[test]
    fn scripted_routing_delegates_nonzero_bits_to_the_fault_table() {
        use crate::attach::counter_banks::BANK_START_FAULT;
        // Same table through the scripted source: every nonzero bit
        // combination runs the production policy.
        for bits in 0..16u64 {
            let mut source = Scripted::sample(CounterMode::Counts, false);
            source.fault_bits = bits;
            let expected = if bits & 1 != 0 || bits & !0xF != 0 {
                Some(CounterIssue::BankRouting)
            } else {
                None
            };
            assert_eq!(
                source.routing().unwrap(),
                expected,
                "scripted bits {bits:#x}"
            );
        }
        for bits in [1u64 << 4, 1u64 << 63] {
            let mut source = Scripted::sample(CounterMode::Counts, false);
            source.fault_bits = bits;
            assert_eq!(
                source.routing().unwrap(),
                Some(CounterIssue::BankRouting),
                "scripted bits {bits:#x}"
            );
        }
        // The scripted override applies only with zero fault bits: a
        // nonzero retired bit overrules a scripted routing failure.
        let mut source = Scripted::sample(CounterMode::Counts, false);
        source.routing = Some(CounterIssue::BankRouting);
        assert_eq!(source.routing().unwrap(), Some(CounterIssue::BankRouting));
        source.fault_bits = BANK_START_FAULT;
        assert_eq!(
            source.routing().unwrap(),
            None,
            "a retired START bit keeps the rows despite the override"
        );
    }

    #[test]
    fn counter_fatal_faults_route_bank_routing_with_rv_bit_only_exhaustion() {
        use crate::attach::counter_banks::{
            BANK_ROUTE_FAULT, BANK_RV_FAULT, BANK_SCOPE_FAULT, BANK_START_FAULT,
        };
        // Twin of the RV lower-bound cell: the route bit fails the read
        // with `BankRouting`, alone and with the RV bit set, while
        // `rv_exhausted` is true only when the RV bit is set.
        for rv in [0, BANK_RV_FAULT] {
            let (_dir, history, snapshot, pool) =
                crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
            assert_eq!(snapshot.original_indices(), [0, 2]);
            let mut source = Scripted::sample(CounterMode::Counts, false);
            let last_stats = source.stats.remove(&1).unwrap();
            source.stats.insert(2, last_stats);
            source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
            source.fault_bits = BANK_ROUTE_FAULT | rv;
            source.published = Some(snapshot);
            let limits = CounterLimits {
                rows: 3,
                rv_keys: 12,
            };
            let generation = NonZeroU64::new(41).unwrap();
            assert_eq!(
                source.rv_exhausted().unwrap(),
                rv != 0,
                "route fatal with rv bit {rv:#x} reports exhaustion only for the RV bit"
            );
            let read = acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
            assert!(
                matches!(read.view().rows, Err(CounterIssue::BankRouting)),
                "route fatal with rv bit {rv:#x} must fail routing: {:?}",
                read.view().rows.as_ref().map(|rows| rows.len())
            );
        }
        // The retired start/scope bits are ignored, alone and with the RV
        // bit set: the bank programs never set them (a START refusal or a
        // scope loss counts per-item evidence instead), so the reader
        // keeps the counts.
        for (name, retired) in [("start", BANK_START_FAULT), ("scope", BANK_SCOPE_FAULT)] {
            for rv in [0, BANK_RV_FAULT] {
                let (_dir, history, snapshot, pool) =
                    crate::attach::counter_banks::tests::growth_snapshot_fixture(false);
                assert_eq!(snapshot.original_indices(), [0, 2]);
                let mut source = Scripted::sample(CounterMode::Counts, false);
                let last_stats = source.stats.remove(&1).unwrap();
                source.stats.insert(2, last_stats);
                source.rvs.push((key(2, 0x1_0000_0204), [1, 0]));
                source.fault_bits = retired | rv;
                source.published = Some(snapshot);
                assert_eq!(
                    source.routing().unwrap(),
                    None,
                    "retired {name} bit with rv bit {rv:#x} must not fail routing"
                );
                assert_eq!(
                    source.rv_exhausted().unwrap(),
                    rv != 0,
                    "retired {name} bit with rv bit {rv:#x} reports exhaustion only for the RV bit"
                );
                let limits = CounterLimits {
                    rows: 3,
                    rv_keys: 12,
                };
                let generation = NonZeroU64::new(41).unwrap();
                let read =
                    acquire(&source, generation, &history, limits, &pool.reserver()).unwrap();
                assert!(
                    read.view().rows.is_ok(),
                    "retired {name} bit with rv bit {rv:#x} must keep the rows: {:?}",
                    read.view().rows.as_ref().map(|rows| rows.len())
                );
            }
        }
    }

    struct NativeGrowthRun {
        // Hold the staged fd budget until the run finishes.
        _fd_limit: crate::test_support::isolation::FdLimitGuard,
        // Kill/reap an owned blocked driver before the Session drops on failure.
        fixture: GrowthDriver,
        session: Session,
        collector: CounterCollector,
        pins: crate::discovery::identity::PinnedObjects,
        slots: Vec<Slot>,
        extra: Slot,
        history: AttachPlan,
        pool: SemanticResourcePool,
        limits: CounterLimits,
        stage: crate::attach::counter_banks::BankReservation,
        expected: GrowthLedger,
        previous: Option<GrowthLedger>,
        case_deadline: std::time::Instant,
        case_budget: std::time::Duration,
        mode: CounterMode,
    }

    impl NativeGrowthRun {
        fn new_with_backend_and_mode(
            final_count: usize,
            case_deadline: std::time::Instant,
            backend: crate::attach::AttachBackend,
            mode: CounterMode,
        ) -> Self {
            use crate::attach::counter_banks::{BankPublication, BankReservation};
            use sha2::Digest;
            use std::io::Read;
            use std::os::unix::fs::MetadataExt;
            use std::path::PathBuf;
            assert!(matches!(final_count, 513 | 8192));
            assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
            assert_eq!(
                env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
                "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
            );
            let fd_limit = ensure_growth_fd_budget(final_count);
            let provider = PathBuf::from(
                std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER")
                    .expect("prebuild counter-bank-growth.c with -DCOUNTER_BANK_GROWTH_PROVIDER"),
            );
            let workload = PathBuf::from(
                std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD")
                    .expect("prebuild counter-bank-growth.c's LP64 dlopen/pthread driver"),
            );
            let mut file = std::fs::File::open(&provider).unwrap();
            let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).unwrap();
            assert_eq!(elf.abi(), p11scope_manifest::elf::ElfAbi::Lp64);
            // One batch symbol walk/index, rather than 8192 defined_symbol parses.
            let wanted: Vec<_> = (0..GROWTH_ENDPOINTS)
                .map(|i| format!("counter_bank_growth_e{i:04x}"))
                .collect();
            let borrowed: Vec<_> = wanted.iter().map(String::as_str).collect();
            let mut index = elf.exports_matching(&borrowed).unwrap();
            index.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(index.len(), GROWTH_ENDPOINTS);
            let mut offsets = Vec::with_capacity(GROWTH_ENDPOINTS);
            for ((name, offset), wanted) in index.iter().zip(&wanted) {
                assert_eq!(name, wanted);
                assert!(elf.is_executable_offset(*offset));
                offsets.push(*offset);
            }
            let mut unique = offsets.clone();
            unique.sort_unstable();
            assert!(
                unique.windows(2).all(|pair| pair[0] != pair[1]),
                "8192 real distinct physical endpoints are required"
            );
            // This source-defined LOCAL FUNC is a separate real executable body,
            // never a fabricated offset, an alias, or an extra accepted link.
            let extra_offset = elf
                .defined_symbol("endpoint_body")
                .unwrap()
                .expect("provider's actual endpoint_body FUNC")
                .file_offset;
            assert!(elf.is_executable_offset(extra_offset));
            assert!(unique.binary_search(&extra_offset).is_err());
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            let digest = p11scope_manifest::identity::hex(&sha2::Sha256::digest(&bytes));
            let pins = crate::discovery::identity::test_fixture::real_scan_pin(
                &provider, None, 1, &digest,
            );
            let object = pins.pinned().next().unwrap().id;
            let selected = file.metadata().unwrap();
            let pinned = pins.file_for(object).unwrap().metadata().unwrap();
            assert_eq!(
                (selected.dev(), selected.ino()),
                (pinned.dev(), pinned.ino())
            );
            let slots: Vec<_> = offsets
                .into_iter()
                .enumerate()
                .map(|(i, offset)| {
                    let mut target = slot(i as u32, 0);
                    target.object = object;
                    target.object_path = provider.to_string_lossy().into_owned();
                    target.file_offset = offset;
                    target.names = vec![wanted[i].clone()];
                    target.aliased = false;
                    target
                })
                .collect();
            let mut extra = slots[0].clone();
            extra.file_offset = extra_offset;
            extra.names = vec!["endpoint_body".into()];
            let fixture = GrowthDriver::spawn(&workload, &provider);
            let policy = crate::plan::AdmissionPolicy::counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            );
            let mut history =
                AttachPlan::from_slots_with_policy(slots[..512].to_vec(), policy).unwrap();
            let cpus = aya::util::nr_cpus().unwrap();
            let pool = SemanticResourcePool::reference_limit(2 * 1024 * 1024 * 1024);
            let base = BankReservation {
                retained_bytes: 128 * 1024 * 1024,
                transient_bytes: 64 * 1024 * 1024,
                metadata_bytes: 32 * 1024 * 1024,
                file_descriptors: cpus.checked_mul(4).unwrap() + 512,
            };
            // Caller envelopes only: no OS limit is changed. Resource admission
            // is a separate controller gate before this ignored cell can run.
            let stage = stage_envelope_for_range(
                mode,
                cpus,
                &slots,
                provider_copy_charge(&pins, &slots),
                backend == crate::attach::AttachBackend::Multi,
            );
            // Embedded bytes, never staged OUT_DIR files: privileged cells
            // also run from a delivered binary (CI shards, Fedora live
            // hosts), where the build directory does not exist.
            let artifact = crate::attach::counter_banks::counter_object_for_mode(mode);
            let scope = crate::attach::Scope::Pid(fixture.child.id());
            let mut session = match backend {
                crate::attach::AttachBackend::Singles => {
                    Session::prepare_counter_banks(&scope, artifact, base, &pool.reserver())
                }
                crate::attach::AttachBackend::Multi => Session::prepare_counter_banks_with_backend(
                    &scope,
                    artifact,
                    base,
                    &pool.reserver(),
                    backend,
                ),
            }
            .unwrap();
            assert_native_growth_backend(&session, backend, false);
            let publication =
                session.stage_counter_banks(&mut history, &pins, stage, &pool.reserver());
            assert!(
                matches!(
                    publication,
                    BankPublication::Published {
                        extent: crate::attach::counter_banks::BankExtent { first: 0, end: 512 },
                        ..
                    }
                ),
                "first growth publication: {publication:?}"
            );
            assert_native_growth_backend(&session, backend, true);
            let limits = CounterLimits {
                rows: final_count,
                rv_keys: 65536,
            };
            let mut run = Self {
                _fd_limit: fd_limit,
                fixture,
                session,
                collector: CounterCollector::new(limits, pool.reserver()),
                pins,
                slots,
                extra,
                history,
                pool,
                limits,
                stage,
                expected: GrowthLedger::empty(),
                previous: None,
                case_deadline,
                case_budget: growth_case_budget(backend, final_count),
                mode,
            };
            run.checkpoint();
            run
        }

        fn checkpoint(&mut self) {
            let actual = self.fixture.ledger();
            assert_eq!(
                actual.hot, self.expected.hot,
                "independent hot-RV completion"
            );
            assert_eq!(
                actual.totals(),
                self.expected.totals(),
                "independent completion totals"
            );
            for (index, (actual, expected)) in
                actual.rows.iter().zip(&self.expected.rows).enumerate()
            {
                assert_eq!(actual, expected, "independent driver row {index}");
            }
            self.sample();
        }

        fn sample(&mut self) {
            let count = self.history.slots.len();
            assert!(
                self.expected.rows[count..]
                    .iter()
                    .all(|row| *row == GrowthLedgerRow::default())
            );
            let read = read_banked(
                &self.session,
                &self.history,
                &self.pins,
                self.limits,
                &self.pool.reserver(),
            )
            .unwrap();
            {
                let view = read.view();
                assert_eq!(view.health, CounterHealth::default());
                assert_eq!(view.kernel, KernelEvidence::default());
                let rows = view.rows.unwrap();
                assert_eq!(rows.len(), count);
                let mut totals = [0u64; 3];
                for (index, row) in rows.iter().enumerate() {
                    let actual = row.view();
                    let expected = self.expected.rows[index];
                    assert_eq!(actual.slot as usize, index);
                    assert_eq!(
                        actual.target,
                        AttachKey {
                            object: self.history.slots[index].object,
                            file_offset: self.history.slots[index].file_offset
                        }
                    );
                    assert_eq!(
                        (actual.entered, actual.returned, actual.errors),
                        (expected.entered, expected.returned, expected.errors),
                        "native cumulative row {index}"
                    );
                    assert_eq!(
                        *actual.rv_counts,
                        self.expected.rv_counts(index),
                        "full64 native RV row {index}"
                    );
                    match self.mode {
                        CounterMode::Counts => {
                            assert_eq!((actual.total_ns, actual.max_ns), (0, 0));
                            assert!(actual.buckets.iter().all(|&value| value == 0));
                        }
                        CounterMode::Timestamps => {
                            assert!(
                                actual.total_ns >= actual.max_ns,
                                "native cumulative timing row {index}"
                            );
                            assert!(actual.buckets.iter().all(|&value| value == 0));
                        }
                        CounterMode::Latency => {
                            assert!(
                                actual.total_ns >= actual.max_ns,
                                "native cumulative timing row {index}"
                            );
                            assert_eq!(
                                actual.buckets.iter().sum::<u64>(),
                                actual.returned,
                                "each native completion lands in exactly one bucket, row {index}"
                            );
                        }
                    }
                    totals[0] += actual.entered;
                    totals[1] += actual.returned;
                    totals[2] += actual.errors;
                }
                assert_eq!(totals, self.expected.totals());
            }
            let observation = self.collector.observe(Ok(read));
            if let Some(previous) = &self.previous {
                let CounterObservation::Advanced { deltas, .. } = observation else {
                    panic!("complete actual growth collection: {observation:?}");
                };
                assert_eq!(deltas.len(), count);
                for (index, delta) in deltas.iter().enumerate() {
                    let before = previous.rows[index];
                    let after = self.expected.rows[index];
                    assert_eq!(delta.slot as usize, index);
                    assert_eq!(
                        (delta.entered, delta.returned, delta.errors),
                        (
                            after.entered - before.entered,
                            after.returned - before.returned,
                            after.errors - before.errors
                        ),
                        "native delta row {index}"
                    );
                    let old_rvs = previous.rv_counts(index);
                    let expected_rvs: BTreeMap<_, _> = self
                        .expected
                        .rv_counts(index)
                        .into_iter()
                        .filter_map(|(rv, now)| {
                            let difference = now - old_rvs.get(&rv).copied().unwrap_or(0);
                            (difference != 0).then_some((rv, difference))
                        })
                        .collect();
                    assert_eq!(delta.rv_counts, expected_rvs, "full64 delta row {index}");
                }
            } else {
                assert_eq!(observation, CounterObservation::Initial);
            }
            self.previous = Some(self.expected.clone());
            eprintln!(
                "{}_GROWTH_CHECKPOINT published={count} totals={:?}",
                self.mode.name().to_uppercase(),
                self.expected.totals()
            );
        }

        /// Loss-aware checkpoint: the fixture ledger must still match
        /// the driver's expected ledger exactly; the kernel evidence
        /// and the RV bound must equal the loss the cell drove, typed
        /// value by typed value. Rows stay exact for what the kernel
        /// counted, and the observation stays accepted (Initial or
        /// Advanced): a counted loss never voids the view.
        fn checkpoint_with_kernel(
            &mut self,
            expected_kernel: KernelEvidence,
            expect_rv_lower_bound: bool,
        ) {
            let actual = self.fixture.ledger();
            assert_eq!(
                actual.hot, self.expected.hot,
                "independent hot-RV completion"
            );
            assert_eq!(
                actual.totals(),
                self.expected.totals(),
                "independent completion totals"
            );
            for (index, (actual, expected)) in
                actual.rows.iter().zip(&self.expected.rows).enumerate()
            {
                assert_eq!(actual, expected, "independent driver row {index}");
            }
            self.sample_with_kernel(expected_kernel, expect_rv_lower_bound);
        }

        /// Loss-aware sample: like `sample`, but the kernel evidence
        /// must equal the driven loss exactly (not default), the RV
        /// bound flag must match, and each row's reported RV keys must
        /// equal the ledger's landed set (the pool may have refused the
        /// hot-range tail per item). Deltas against the previous
        /// sample's landed sets must be exact as well.
        fn sample_with_kernel(
            &mut self,
            expected_kernel: KernelEvidence,
            expect_rv_lower_bound: bool,
        ) {
            let count = self.history.slots.len();
            assert!(
                self.expected.rows[count..]
                    .iter()
                    .all(|row| *row == GrowthLedgerRow::default())
            );
            // A routing failure returns Err here, so this unwrap pins
            // "no bank_routing": the loss under test is counted, not fatal.
            let read = read_banked(
                &self.session,
                &self.history,
                &self.pins,
                self.limits,
                &self.pool.reserver(),
            )
            .unwrap();
            {
                let view = read.view();
                assert_eq!(view.health, CounterHealth::default());
                assert_eq!(view.kernel, expected_kernel);
                assert_eq!(view.rv_lower_bound, expect_rv_lower_bound);
                let rows = view.rows.unwrap();
                assert_eq!(rows.len(), count);
                let mut totals = [0u64; 3];
                for (index, row) in rows.iter().enumerate() {
                    let actual = row.view();
                    let expected = self.expected.rows[index];
                    assert_eq!(actual.slot as usize, index);
                    assert_eq!(
                        actual.target,
                        AttachKey {
                            object: self.history.slots[index].object,
                            file_offset: self.history.slots[index].file_offset
                        }
                    );
                    assert_eq!(
                        (actual.entered, actual.returned, actual.errors),
                        (expected.entered, expected.returned, expected.errors),
                        "native cumulative row {index}"
                    );
                    assert_eq!(
                        *actual.rv_counts,
                        growth_reported_rv_counts(&self.expected, index),
                        "landed full64 native RV row {index}"
                    );
                    match self.mode {
                        CounterMode::Counts => {
                            assert_eq!((actual.total_ns, actual.max_ns), (0, 0));
                            assert!(actual.buckets.iter().all(|&value| value == 0));
                        }
                        CounterMode::Timestamps => {
                            assert!(
                                actual.total_ns >= actual.max_ns,
                                "native cumulative timing row {index}"
                            );
                            assert!(actual.buckets.iter().all(|&value| value == 0));
                        }
                        CounterMode::Latency => {
                            assert!(
                                actual.total_ns >= actual.max_ns,
                                "native cumulative timing row {index}"
                            );
                            assert_eq!(
                                actual.buckets.iter().sum::<u64>(),
                                actual.returned,
                                "each native completion lands in exactly one bucket, row {index}"
                            );
                        }
                    }
                    totals[0] += actual.entered;
                    totals[1] += actual.returned;
                    totals[2] += actual.errors;
                }
                assert_eq!(totals, self.expected.totals());
            }
            let observation = self.collector.observe(Ok(read));
            if let Some(previous) = &self.previous {
                let CounterObservation::Advanced { deltas, .. } = observation else {
                    panic!("complete actual growth collection: {observation:?}");
                };
                assert_eq!(deltas.len(), count);
                for (index, delta) in deltas.iter().enumerate() {
                    let before = previous.rows[index];
                    let after = self.expected.rows[index];
                    assert_eq!(delta.slot as usize, index);
                    assert_eq!(
                        (delta.entered, delta.returned, delta.errors),
                        (
                            after.entered - before.entered,
                            after.returned - before.returned,
                            after.errors - before.errors
                        ),
                        "native delta row {index}"
                    );
                    let now_reported = growth_reported_rv_counts(&self.expected, index);
                    let before_reported = growth_reported_rv_counts(previous, index);
                    let expected_rvs: BTreeMap<_, _> = now_reported
                        .into_iter()
                        .filter_map(|(rv, now)| {
                            let difference = now - before_reported.get(&rv).copied().unwrap_or(0);
                            (difference != 0).then_some((rv, difference))
                        })
                        .collect();
                    assert_eq!(
                        delta.rv_counts, expected_rvs,
                        "landed full64 delta row {index}"
                    );
                }
            } else {
                assert_eq!(observation, CounterObservation::Initial);
            }
            self.previous = Some(self.expected.clone());
            eprintln!(
                "{}_GROWTH_CHECKPOINT published={count} totals={:?}",
                self.mode.name().to_uppercase(),
                self.expected.totals()
            );
        }

        /// Loss-aware finish: RELEASE, then the same close discipline
        /// as `finish` with every sample carrying the driven loss.
        fn finish_with_kernel(
            mut self,
            release_kernel: KernelEvidence,
            expect_rv_lower_bound: bool,
        ) {
            self.fixture.command("RELEASE");
            self.fixture.expect("RELEASED 0 0000000000000204");
            self.expected.rows[0].returned += 1;
            self.expected.rows[0].rvs[1] += 1;
            self.checkpoint_with_kernel(release_kernel, expect_rv_lower_bound);
            let count = self.history.slots.len();
            assert!(
                self.expected.rows[..count]
                    .iter()
                    .all(|row| row.entered > 0 && row.returned > 0)
            );
            self.fixture.command("QUIT");
            self.fixture.expect(&format!("DONE {count}"));
            self.fixture.wait_after_done();
            self.sample_with_kernel(release_kernel, expect_rv_lower_bound);
            if self.mode.has_timing() {
                self.assert_held_timing();
            }
            self.session.stop_gate().request_stop();
            let case_deadline = self.case_deadline;
            let mut progress = Vec::new();
            self.session
                .detach_producers_driven(
                    || std::time::Instant::now() >= case_deadline,
                    &mut progress,
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "producer close failed or exceeded the original case deadline; cleanup unproved: {error:#}\ncleanup progress:\n{}",
                        String::from_utf8_lossy(&progress)
                    )
                });
            assert!(self.session.producers_detached() && self.session.stop_gate().quiescent());
            let starts: aya::maps::HashMap<_, StartKey, CallStart> =
                aya::maps::HashMap::try_from(self.session.ebpf.map("START").unwrap()).unwrap();
            assert!(starts.keys().next().is_none());
            let owner = Array::<_, ThreadOwnerControl>::try_from(
                self.session.ebpf.map("OWNER_CTL").unwrap(),
            )
            .unwrap()
            .get(&0, 0)
            .unwrap();
            assert_eq!(
                (owner.outstanding, owner.poison, owner.abandoned_start),
                (0, 0, 0)
            );
            let banks = self.bank_ids().len();
            eprintln!(
                "{}_GROWTH_POPULATION allocated={count} published={count} exercised={count} banks={banks} ledger_completed={}",
                self.mode.name().to_uppercase(),
                self.expected.totals()[1]
            );
            drop(self.collector);
            drop(self.session);
            assert_eq!(
                self.pool.snapshot().charged_bytes,
                SEMANTIC_TRANSITION_SCRATCH
            );
            let started = self
                .case_deadline
                .checked_sub(self.case_budget)
                .expect("case deadline follows its budget");
            let elapsed = std::time::Instant::now().saturating_duration_since(started);
            assert!(
                std::time::Instant::now() < self.case_deadline,
                "native growth case exceeded its original {:?} budget after {elapsed:?}",
                self.case_budget
            );
        }

        fn held_start(&self) -> (u64, u32, u64) {
            let starts: aya::maps::HashMap<_, StartKey, CallStart> =
                aya::maps::HashMap::try_from(self.session.ebpf.map("START").unwrap()).unwrap();
            let keys: Vec<_> = starts.keys().take(2).collect::<Result<_, _>>().unwrap();
            assert_eq!(keys.len(), 1, "one actual old START must remain held");
            assert_eq!((keys[0].slot, keys[0]._pad), (0, 0));
            let start = starts.get(&keys[0], 0).unwrap();
            assert_eq!(start.object_required, 0);
            if self.mode.has_timing() {
                assert_ne!(start.ts_ns, 0, "a timing START holds the entry clock");
            } else {
                assert_eq!(start.ts_ns, 0);
            }
            (keys[0].pid_tgid, keys[0].slot, start.slot_id)
        }

        fn assert_held_timing(&self) {
            // The row-0 call was held from START to RELEASE across the whole
            // run: its single completion carries a multi-syscall span on the
            // nanosecond clock, so cumulative total and max are both live.
            let read = read_banked(
                &self.session,
                &self.history,
                &self.pins,
                self.limits,
                &self.pool.reserver(),
            )
            .unwrap();
            let view = read.view();
            assert_eq!(view.mode, self.mode);
            let rows = view.rows.unwrap();
            let first = rows[0].view();
            assert_eq!(first.slot, 0);
            assert!(first.entered > 0 && first.returned > 0);
            assert!(
                first.total_ns > 0 && first.max_ns > 0,
                "the whole-run held call carries live timing"
            );
            if self.mode.has_histogram() {
                assert_eq!(
                    first.buckets.iter().sum::<u64>(),
                    first.returned,
                    "every row-0 completion lands in exactly one bucket"
                );
            }
        }

        fn bank_ids(&self) -> Vec<u32> {
            let view = self
                .session
                .counter_bank_view(&self.history, &self.pins, &self.pool.reserver())
                .unwrap();
            (0..self.history.slots.len())
                .step_by(512)
                .map(|index| {
                    let (Map::PerCpuArray(data), cell) = view.bank_cell(index as u32).unwrap()
                    else {
                        panic!("retained per-CPU bank required");
                    };
                    assert_eq!(cell, 0);
                    data.info().unwrap().id()
                })
                .collect()
        }

        fn grow(&mut self, end: usize) {
            let first = self.history.slots.len();
            let ids = self.bank_ids();
            let candidate = AttachPlan::from_slots_with_policy(
                self.slots[..end].to_vec(),
                self.history.admission_policy(),
            )
            .unwrap();
            let delta = self.history.extend_exact(candidate).unwrap();
            assert_eq!(delta.new.len(), end - first);
            assert!(delta.retire.is_empty() && delta.replace.is_empty());
            let publication = self.session.stage_counter_banks(
                &mut self.history,
                &self.pins,
                self.stage,
                &self.pool.reserver(),
            );
            assert_growth_published(publication, first as u32, end as u32);
            assert_eq!(self.history.counter_consumed_end() as usize, end);
            let after = self.bank_ids();
            assert_eq!(after[..ids.len()], ids);
            assert_eq!(
                after
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                after.len()
            );
        }

        fn step(&mut self, index: usize) {
            let rv = GROWTH_RVS[index % 3];
            self.fixture.command(&format!("STEP {index}"));
            self.fixture.expect(&format!("STEP {index} {rv:016x}"));
            self.expected.call(index, rv);
            self.checkpoint();
        }

        fn refuse_n_plus_one(&mut self) {
            assert_eq!(self.history.slots.len(), GROWTH_ENDPOINTS);
            let before = self.history.clone();
            let ids = self.bank_ids();
            let charge = self.pool.snapshot().charged_bytes;
            // One real new physical helper plus 8192 retained original cells is
            // a lifetime demand of 8193 even if the fresh snapshot lists only it.
            let candidate = AttachPlan::from_slots_with_policy(
                vec![self.extra.clone()],
                self.history.admission_policy(),
            )
            .unwrap();
            let error = self.history.extend_exact(candidate).unwrap_err();
            assert!(
                error.contains("8193") && error.contains("8192") && error.contains("counter"),
                "{error}"
            );
            assert!(
                self.history == before,
                "N+1 refusal is atomic before native work"
            );
            assert_eq!(self.history.counter_consumed_end(), 8192);
            assert_eq!(self.pool.snapshot().charged_bytes, charge);
            assert_eq!(self.bank_ids(), ids);
            self.checkpoint();
        }

        fn finish(mut self) {
            self.fixture.command("RELEASE");
            self.fixture.expect("RELEASED 0 0000000000000204");
            self.expected.rows[0].returned += 1;
            self.expected.rows[0].rvs[1] += 1;
            self.checkpoint();
            let count = self.history.slots.len();
            assert!(
                self.expected.rows[..count]
                    .iter()
                    .all(|row| row.entered > 0 && row.returned > 0)
            );
            self.fixture.command("QUIT");
            self.fixture.expect(&format!("DONE {count}"));
            self.fixture.wait_after_done();
            self.sample(); // No extra credit or hidden health failure on driver exit.
            if self.mode.has_timing() {
                self.assert_held_timing();
            }
            self.session.stop_gate().request_stop();
            // Normal stop uses only what remains of the original whole-case
            // budget. Driver commands/reap retain their separate 5s bounds.
            let case_deadline = self.case_deadline;
            let mut progress = Vec::new();
            self.session
                .detach_producers_driven(
                    || std::time::Instant::now() >= case_deadline,
                    &mut progress,
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "producer close failed or exceeded the original case deadline; cleanup unproved: {error:#}\ncleanup progress:\n{}",
                        String::from_utf8_lossy(&progress)
                    )
                });
            assert!(self.session.producers_detached() && self.session.stop_gate().quiescent());
            let starts: aya::maps::HashMap<_, StartKey, CallStart> =
                aya::maps::HashMap::try_from(self.session.ebpf.map("START").unwrap()).unwrap();
            assert!(starts.keys().next().is_none());
            let owner = Array::<_, ThreadOwnerControl>::try_from(
                self.session.ebpf.map("OWNER_CTL").unwrap(),
            )
            .unwrap()
            .get(&0, 0)
            .unwrap();
            assert_eq!(
                (owner.outstanding, owner.poison, owner.abandoned_start),
                (0, 0, 0)
            );
            let banks = self.bank_ids().len();
            eprintln!(
                "{}_GROWTH_POPULATION allocated={count} published={count} exercised={count} banks={banks} ledger_completed={}",
                self.mode.name().to_uppercase(),
                self.expected.totals()[1]
            );
            drop(self.collector);
            drop(self.session);
            assert_eq!(
                self.pool.snapshot().charged_bytes,
                SEMANTIC_TRANSITION_SCRATCH
            );
            let started = self
                .case_deadline
                .checked_sub(self.case_budget)
                .expect("case deadline follows its budget");
            let elapsed = std::time::Instant::now().saturating_duration_since(started);
            assert!(
                std::time::Instant::now() < self.case_deadline,
                "native growth case exceeded its original {:?} budget after {elapsed:?}",
                self.case_budget
            );
        }
    }

    fn native_growth_population(final_count: usize) {
        native_growth_population_with_backend(final_count, crate::attach::AttachBackend::Singles);
    }

    fn native_growth_population_with_backend(
        final_count: usize,
        backend: crate::attach::AttachBackend,
    ) {
        native_growth_population_with_backend_and_mode(final_count, backend, CounterMode::Counts);
    }

    /// Whole-case budget for a growth cell. Singles teardown closes every
    /// link serially, so its budget adds a per-link close allowance to the
    /// case budget; Multi keeps the flat case budget.
    fn growth_case_budget(
        backend: crate::attach::AttachBackend,
        final_count: usize,
    ) -> std::time::Duration {
        match backend {
            crate::attach::AttachBackend::Singles => {
                // Two links per endpoint plus the bank, keepalive and lifecycle links.
                let links = u32::try_from(2 * final_count + 3).expect("growth link count fits u32");
                GROWTH_CASE_BUDGET + GROWTH_SINGLES_CLOSE_PER_LINK * links
            }
            crate::attach::AttachBackend::Multi => GROWTH_CASE_BUDGET,
        }
    }

    #[test]
    fn growth_case_budget_derives_singles_deadline_from_links() {
        use crate::attach::AttachBackend;
        use std::time::Duration;
        // Singles: the 60 s case budget plus 100 ms per link (two per
        // endpoint plus the bank, keepalive and lifecycle links).
        assert_eq!(
            growth_case_budget(AttachBackend::Singles, 513),
            Duration::from_secs(60) + Duration::from_millis(100) * 1029
        );
        assert_eq!(
            growth_case_budget(AttachBackend::Singles, 8192),
            Duration::from_secs(60) + Duration::from_millis(100) * 16387
        );
        // Multi: the flat 60 s case budget, unchanged.
        assert_eq!(
            growth_case_budget(AttachBackend::Multi, 513),
            Duration::from_secs(60)
        );
        assert_eq!(
            growth_case_budget(AttachBackend::Multi, 8192),
            Duration::from_secs(60)
        );
    }

    fn native_growth_population_with_backend_and_mode(
        final_count: usize,
        backend: crate::attach::AttachBackend,
        mode: CounterMode,
    ) {
        let budget = growth_case_budget(backend, final_count);
        let case_deadline = std::time::Instant::now() + budget;
        let mut run =
            NativeGrowthRun::new_with_backend_and_mode(final_count, case_deadline, backend, mode);
        run.fixture.command("START");
        run.fixture.expect("HELD 0");
        run.expected.rows[0].entered += 1;
        let held = run.held_start();
        run.checkpoint();
        run.step(511);
        run.grow(513);
        assert_native_growth_backend(&run.session, backend, true);
        assert_eq!(run.held_start(), held);
        run.checkpoint();
        run.step(512);
        if final_count == GROWTH_ENDPOINTS {
            run.grow(GROWTH_ENDPOINTS);
            assert_native_growth_backend(&run.session, backend, true);
            assert_eq!(run.held_start(), held);
            run.checkpoint();
            run.step(8191);
            assert_eq!(run.bank_ids().len(), 16);
        } else {
            assert_eq!(run.bank_ids().len(), 2);
        }
        run.fixture.command(&format!("RUN 0 {final_count}"));
        run.fixture.expect(&format!("RAN 0 {final_count}"));
        for index in 0..final_count {
            run.expected.call(index, GROWTH_RVS[index % 3]);
        }
        run.checkpoint();
        // A three-value full64 range is useful traffic, not RV/START exhaustion.
        let index = final_count - 1;
        let first = 0x2_0000_0204;
        run.fixture
            .command(&format!("HOT_RV {index} {first:016x} 3"));
        run.fixture
            .expect(&format!("HOT_RV {index} {first:016x} 3"));
        for rv in first..first + 3 {
            run.expected.call(index, rv);
        }
        run.expected.hot = Some(GrowthHotRange {
            index,
            first,
            count: 3,
            completed: 3,
        });
        assert_eq!(run.held_start(), held);
        run.checkpoint();
        if final_count == GROWTH_ENDPOINTS {
            run.refuse_n_plus_one();
        }
        run.finish();
    }

    /// RV-exhaustion loss driver (design §6.1): full 8192-endpoint
    /// staging, then one 65537-key hot range overfills the 65536-key
    /// RV pool. Expected failures derive from the verified driver
    /// ledger, never from the read.
    fn native_rv_exhaustion_keeps_counting(mode: CounterMode) {
        let backend = crate::attach::AttachBackend::Singles;
        let final_count = GROWTH_ENDPOINTS;
        let budget = growth_case_budget(backend, final_count);
        let case_deadline = std::time::Instant::now() + budget;
        let mut run =
            NativeGrowthRun::new_with_backend_and_mode(final_count, case_deadline, backend, mode);
        run.fixture.command("START");
        run.fixture.expect("HELD 0");
        run.expected.rows[0].entered += 1;
        let held = run.held_start();
        run.checkpoint_with_kernel(KernelEvidence::default(), false);
        run.step(511);
        run.grow(513);
        assert_native_growth_backend(&run.session, backend, true);
        assert_eq!(run.held_start(), held);
        run.checkpoint_with_kernel(KernelEvidence::default(), false);
        run.step(512);
        run.grow(GROWTH_ENDPOINTS);
        assert_native_growth_backend(&run.session, backend, true);
        assert_eq!(run.held_start(), held);
        run.checkpoint_with_kernel(KernelEvidence::default(), false);
        run.step(8191);
        assert_eq!(run.bank_ids().len(), 16);
        run.fixture.command(&format!("RUN 0 {final_count}"));
        run.fixture.expect(&format!("RAN 0 {final_count}"));
        for index in 0..final_count {
            run.expected.call(index, GROWTH_RVS[index % 3]);
        }
        run.checkpoint_with_kernel(KernelEvidence::default(), false);
        // One call per value over the pool boundary: the range head
        // lands, the tail fails per item, the view stays fresh. The
        // first value clears every known kind (the self-test pins the
        // 0x100000204 collision shape this avoids).
        let index = final_count - 1;
        let first = 0x2_0000_0000u64;
        run.fixture
            .command(&format!("HOT_RV {index} {first:016x} 65537"));
        run.fixture
            .expect(&format!("HOT_RV {index} {first:016x} 65537"));
        for rv in first..first + 65537 {
            run.expected.call(index, rv);
        }
        run.expected.hot = Some(GrowthHotRange {
            index,
            first,
            count: 65537,
            completed: 65537,
        });
        assert_eq!(run.held_start(), held);
        let distinct = growth_distinct_rv_keys(&run.expected);
        assert!(
            distinct > GROWTH_RV_POOL,
            "the hot range overfills the RV pool"
        );
        let exhausted = KernelEvidence {
            rv_update_failures: distinct - GROWTH_RV_POOL,
            ..KernelEvidence::default()
        };
        run.checkpoint_with_kernel(exhausted, true);
        // A later RUN reuses landed keys only: Advanced with exact deltas.
        run.fixture.command(&format!("RUN 0 {final_count}"));
        run.fixture.expect(&format!("RAN 0 {final_count}"));
        for index in 0..final_count {
            run.expected.call(index, GROWTH_RVS[index % 3]);
        }
        run.checkpoint_with_kernel(exhausted, true);
        // RELEASE inserts the one new (0, 0x204) key into the full
        // pool: exactly one more per-item failure, derived from the
        // release ledger rather than asserted as a constant.
        let mut released_ledger = run.expected.clone();
        released_ledger.rows[0].returned += 1;
        released_ledger.rows[0].rvs[1] += 1;
        let released_distinct = growth_distinct_rv_keys(&released_ledger);
        assert_eq!(released_distinct, distinct + 1);
        let released = KernelEvidence {
            rv_update_failures: released_distinct - GROWTH_RV_POOL,
            ..KernelEvidence::default()
        };
        run.finish_with_kernel(released, true);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and separate FD/memory/native admission for RV-pool exhaustion after the qualified 8192 pilot"]
    fn counter_bank_session_rv_exhaustion_keeps_counting_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_rv_exhaustion_keeps_counting_lp64",
            );
            return;
        }
        native_rv_exhaustion_keeps_counting(CounterMode::Counts);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and separate FD/memory/native admission for RV-pool exhaustion after the qualified 8192 pilot"]
    fn counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64",
            );
            return;
        }
        native_rv_exhaustion_keeps_counting(CounterMode::Timestamps);
    }

    #[test]
    fn counter_growth_helper_deadlines_refuse_incomplete_cleanup() {
        use std::process::{Command, Stdio};
        use std::time::Instant;
        let child = Command::new("/bin/sh")
            .args(["-c", "printf 'READY 1 8192\n'; IFS= read -r unused"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        let mut fixture = GrowthDriver::from_child(child);
        // A whole-operation deadline expires even with a buffered ledger row;
        // another line must not acquire a fresh five-second allowance.
        fixture.buffered.extend(b"ROW 0 0 0 0 0 0 0 0\n");
        fixture.operation_deadline = Instant::now();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fixture.line())).is_err());
        fixture.operation_deadline = Instant::now() + GROWTH_OPERATION_BUDGET;
        fixture.expect("ROW 0 0 0 0 0 0 0 0");
        assert!(
            growth_reap_until(&mut fixture.child, Instant::now())
                .unwrap()
                .is_none(),
            "a pending child is not successful exit proof"
        );
        fixture.child.kill().unwrap();
        assert!(
            growth_reap_until(&mut fixture.child, Instant::now() + GROWTH_OPERATION_BUDGET)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and authorized 513-endpoint native attachment"]
    fn counter_bank_session_boundary_511_512_counts_growth_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_lp64",
            );
            return;
        }
        native_growth_population(513);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, proven kernel Multi PID filtering, and authorized 513-endpoint native Multi attachment"]
    fn counter_bank_session_boundary_511_512_counts_growth_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_multi_lp64",
            );
            return;
        }
        native_growth_population_with_backend(513, crate::attach::AttachBackend::Multi);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures and separate FD/memory/native admission for 8192 distinct endpoints after the boundary pilot"]
    fn counter_bank_session_useful_8192_counts_growth_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_lp64",
            );
            return;
        }
        native_growth_population(8192);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, selected format2 object, and separate FD/memory/native admission for 8192 distinct endpoints after the qualified Multi513 pilot"]
    fn counter_bank_session_useful_8192_counts_growth_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_multi_lp64",
            );
            return;
        }
        native_growth_population_with_backend(8192, crate::attach::AttachBackend::Multi);
    }

    /// Growth-fixture parts for Engine-driven counter cells: the same
    /// provider, workload, pins and slots the direct-session harness uses,
    /// but no Session (the Engine builds it through the start chain).
    struct EngineCounterFixture {
        provider: std::path::PathBuf,
        digest: String,
        object: crate::discovery::identity::PinnedObjectId,
        fixture: GrowthDriver,
        pins: crate::discovery::identity::PinnedObjects,
        slots: Vec<Slot>,
        extra: Slot,
    }

    /// Owned growth fixtures a cell compiles itself: the provider and
    /// its dlopen/pthread driver from
    /// `tests/fixtures/counter-bank-growth.c`. The tempdir outlives
    /// the capture through the owning cell.
    struct OwnedGrowthFixtures {
        _dir: tempfile::TempDir,
        provider: std::path::PathBuf,
        workload: std::path::PathBuf,
    }

    /// Compile the owned growth fixtures with `cc`, as other cells
    /// compile theirs: the provider shares the source with
    /// `-DCOUNTER_BANK_GROWTH_PROVIDER`, the driver links
    /// `-ldl -lpthread`.
    fn build_owned_growth_fixtures() -> OwnedGrowthFixtures {
        use std::process::Command;
        let source = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/counter-bank-growth.c");
        assert!(source.is_file(), "growth fixture source is missing");
        let dir = tempfile::tempdir().expect("fixture tempdir");
        let provider = dir.path().join("provider.so");
        let workload = dir.path().join("driver");
        let output = Command::new("cc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fPIC",
                "-shared",
                "-DCOUNTER_BANK_GROWTH_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .output()
            .expect("running cc for the growth provider");
        assert!(
            output.status.success(),
            "growth provider build failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = Command::new("cc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
            .arg(&source)
            .arg("-o")
            .arg(&workload)
            .args(["-ldl", "-lpthread"])
            .output()
            .expect("running cc for the growth driver");
        assert!(
            output.status.success(),
            "growth driver build failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        OwnedGrowthFixtures {
            _dir: dir,
            provider,
            workload,
        }
    }

    fn engine_counter_fixture() -> EngineCounterFixture {
        use std::path::PathBuf;
        let provider = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER")
                .expect("prebuild counter-bank-growth.c with -DCOUNTER_BANK_GROWTH_PROVIDER"),
        );
        let workload = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD")
                .expect("prebuild counter-bank-growth.c's LP64 dlopen/pthread driver"),
        );
        engine_counter_fixture_from(&provider, &workload)
    }

    /// The Engine-driven counter fixture over explicit provider and
    /// workload paths: the same pins, slots and driver the env-based
    /// entry builds, for cells that compile their own fixtures.
    fn engine_counter_fixture_from(
        provider: &std::path::Path,
        workload: &std::path::Path,
    ) -> EngineCounterFixture {
        use sha2::Digest;
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        let mut file = std::fs::File::open(provider).unwrap();
        let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).unwrap();
        assert_eq!(elf.abi(), p11scope_manifest::elf::ElfAbi::Lp64);
        let wanted: Vec<_> = (0..GROWTH_ENDPOINTS)
            .map(|i| format!("counter_bank_growth_e{i:04x}"))
            .collect();
        let borrowed: Vec<_> = wanted.iter().map(String::as_str).collect();
        let mut index = elf.exports_matching(&borrowed).unwrap();
        index.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(index.len(), GROWTH_ENDPOINTS);
        let mut offsets = Vec::with_capacity(GROWTH_ENDPOINTS);
        for ((name, offset), wanted) in index.iter().zip(&wanted) {
            assert_eq!(name, wanted);
            assert!(elf.is_executable_offset(*offset));
            offsets.push(*offset);
        }
        let mut unique = offsets.clone();
        unique.sort_unstable();
        assert!(
            unique.windows(2).all(|pair| pair[0] != pair[1]),
            "8192 real distinct physical endpoints are required"
        );
        let extra_offset = elf
            .defined_symbol("endpoint_body")
            .unwrap()
            .expect("provider's actual endpoint_body FUNC")
            .file_offset;
        assert!(elf.is_executable_offset(extra_offset));
        assert!(unique.binary_search(&extra_offset).is_err());
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        let digest = p11scope_manifest::identity::hex(&sha2::Sha256::digest(&bytes));
        let pins =
            crate::discovery::identity::test_fixture::real_scan_pin(provider, None, 1, &digest);
        let object = pins.pinned().next().unwrap().id;
        let selected = file.metadata().unwrap();
        let pinned = pins.file_for(object).unwrap().metadata().unwrap();
        assert_eq!(
            (selected.dev(), selected.ino()),
            (pinned.dev(), pinned.ino())
        );
        let slots: Vec<_> = offsets
            .into_iter()
            .enumerate()
            .map(|(i, offset)| {
                let mut target = slot(i as u32, 0);
                target.object = object;
                target.object_path = provider.to_string_lossy().into_owned();
                target.file_offset = offset;
                target.names = vec![wanted[i].clone()];
                target.aliased = false;
                target
            })
            .collect();
        let mut extra = slots[0].clone();
        extra.file_offset = extra_offset;
        extra.names = vec!["endpoint_body".into()];
        let fixture = GrowthDriver::spawn(workload, provider);
        EngineCounterFixture {
            provider: provider.to_path_buf(),
            digest,
            object,
            fixture,
            pins,
            slots,
            extra,
        }
    }

    /// A second pin set over the same provider file for growth candidates;
    /// the assigned ID must match the fixture's, or slots would dangle.
    fn repin_counter_fixture(
        parts: &EngineCounterFixture,
    ) -> crate::discovery::identity::PinnedObjects {
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            &parts.provider,
            None,
            1,
            &parts.digest,
        );
        assert_eq!(pins.pinned().next().unwrap().id, parts.object);
        pins
    }

    /// Owning module for injected counter slots, mirroring what discovery
    /// would have scanned: one heuristic table over the fixture endpoints,
    /// bound to the fixture pins. The Engine rebuilds its plan from these
    /// modules during loader arming; without them the rebuild retires every
    /// injected slot and staging refuses Topology on the all-inactive plan.
    fn counter_module_for_slots(
        provider: &std::path::Path,
        pins: &crate::discovery::identity::PinnedObjects,
        object: crate::discovery::identity::PinnedObjectId,
        slots: &[Slot],
    ) -> crate::discovery::identity::ReconciledModule {
        use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
        let key = pins.summary(object).unwrap().key;
        // The loader-arming rebuild re-binds this module against the pins,
        // and the bind key includes the mount namespace. `real_scan_pin`
        // records a synthetic `{device: 1, inode: minor}` namespace, so the
        // module must reproduce it exactly or the bind drops the module.
        let mount_namespace = crate::process::MountNamespaceId {
            device: 1,
            inode: key.device.minor,
        };
        let path = provider.display().to_string();
        let entries = slots
            .iter()
            .map(|slot| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: path.clone(),
                file_offset: slot.file_offset,
            })
            .collect::<Vec<_>>();
        crate::discovery::identity::ReconciledModule {
            scanned: ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                view: crate::process::ProcessViewId(0),
                mount_namespace,
                key,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                path,
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
                exports: vec!["C_GetFunctionList".to_string()],
                tables: vec![ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries,
                    null_entries: vec![],
                    unpinned: vec![],
                    address: 0x7000,
                    file_offset: Some(0),
                    live_return: false,
                    manifest_supported: false,
                    extension_impossible: false,
                }],
                interfaces: vec![],
            },
            object,
            entry_objects: vec![vec![object; slots.len()]],
            forward_verified: vec![vec![false; slots.len()]],
            exports: Default::default(),
            getter_present: false,
            witness_fault: false,
        }
    }

    fn engine_over_counter_fixture(
        parts: &mut EngineCounterFixture,
        slots: Vec<Slot>,
    ) -> crate::discovery::engine::Engine {
        let pid = parts.fixture.child.id();
        engine_over_counter_fixture_with_scope(parts, slots, crate::attach::Scope::Pid(pid))
    }

    fn engine_over_counter_fixture_with_scope(
        parts: &mut EngineCounterFixture,
        slots: Vec<Slot>,
        scope: crate::attach::Scope,
    ) -> crate::discovery::engine::Engine {
        let mut engine = crate::discovery::engine::Engine::empty_for_test();
        let pid = parts.fixture.child.id();
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), pid).unwrap();
        let modules = vec![counter_module_for_slots(
            &parts.provider,
            &parts.pins,
            parts.object,
            &slots,
        )];
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            slots,
            crate::plan::AdmissionPolicy::detailed(),
        )
        .unwrap();
        let pins = std::mem::replace(
            &mut parts.pins,
            crate::discovery::identity::PinnedObjects::empty(),
        );
        engine.inject_counter_start_state_for_test(scope, vec![view], plan, pins, modules);
        engine
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven first-512 Counts staging"]
    fn counter_engine_stages_first_512_counts_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_engine_stages_first_512_counts_multi_lp64",
            );
            return;
        }
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        assert_native_growth_backend(&session, crate::attach::AttachBackend::Multi, true);
        let budgets = session.counter_budgets(0).unwrap();
        assert_eq!(budgets.endpoints.published, 512);
        // S9 Multi finite-stop proof: teardown reuses the existing drop
        // path with no new machinery, and a Multi detach of one link per
        // object completes promptly. The Singles stop-estimate twin is a
        // later slice (its ~16k-link detach is the slow one).
        let stop = std::time::Instant::now();
        drop(session);
        drop(engine);
        assert!(
            stop.elapsed() < std::time::Duration::from_secs(120),
            "Multi counter stop is finite and prompt, took {:?}",
            stop.elapsed()
        );
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven growth to 8192, then an atomic over-ceiling refusal"]
    fn counter_engine_growth_over_ceiling_refuses_atomically_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_engine_growth_over_ceiling_refuses_atomically_lp64",
            );
            return;
        }
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        // Grow to the 8192 endpoint ceiling through the production apply path.
        let full = parts.slots.clone();
        let fresh = full[512..].to_vec();
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            full,
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!((completed, failed), (7680, 0));
        assert!(
            partials.is_empty(),
            "clean growth marks no PARTIAL: {partials:?}"
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192
        );
        // One endpoint past the ceiling refuses atomically. Validated plan
        // constructors cap at 8192, so the twin hand-extends the plan to
        // reach the staging gate — the same gate production hits for memory
        // over-ceiling on larger hosts (unreachable for counts at this
        // host's CPU count, where the ceiling is the full 8192).
        let mut past = parts.slots.clone();
        let mut last = parts.extra.clone();
        last.index = 8192;
        past.push(last);
        let fresh = past[8192..].to_vec();
        let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
            past[..8192].to_vec(),
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        plan.slots.push(past[8192].clone());
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!(completed, 0);
        assert_eq!(failed, 0);
        assert_eq!(partials.len(), 1);
        assert!(
            partials[0].contains("8193 endpoints exceed the 8192 counter ceiling"),
            "refusal states the budget in plain words with the counts: {}",
            partials[0]
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192,
            "the published prefix stays intact"
        );
        // The intact prefix stays readable through the collection path.
        let mut collection = crate::metrics::CaptureCollection::new(Some(
            crate::metrics::CounterCaptureInputs::new(
                CounterMode::Counts,
                8192,
                65536,
                engine.counter_reserver(),
            ),
        ));
        let snapshot = collection
            .fresh(&session, engine.plan(), engine.pinned(), true)
            .unwrap();
        assert_eq!(snapshot.reports().len(), 8192);
        drop(session);
        drop(engine);
    }

    /// Exclusively owned cgroup for counter scope cells: the fixture child
    /// moves in, so it is the only in-scope task and no foreign discovery
    /// record disturbs the deterministic prefix. Declared before the
    /// fixture so it drops (and removes the emptied dir) after the child.
    struct OwnedCounterCgroup {
        path: std::path::PathBuf,
    }

    impl OwnedCounterCgroup {
        fn create() -> std::io::Result<Self> {
            let path = std::path::PathBuf::from(format!(
                "/sys/fs/cgroup/p11scope-a27counter-{}",
                std::process::id()
            ));
            std::fs::create_dir(&path)?;
            Ok(Self { path })
        }

        fn move_in(&self, pid: u32) -> std::io::Result<()> {
            std::fs::write(self.path.join("cgroup.procs"), pid.to_string())
        }
    }

    impl Drop for OwnedCounterCgroup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir(&self.path);
        }
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures, a cgroup v2 hierarchy, and authorized native Multi staging as root: Engine-driven cgroup growth to 8192, then an atomic over-ceiling refusal"]
    fn counter_engine_growth_cgroup_counts_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_engine_growth_cgroup_counts_multi_lp64",
            );
            return;
        }
        let group =
            OwnedCounterCgroup::create().expect("cgroup v2 hierarchy for the counter cgroup cell");
        let mut parts = engine_counter_fixture();
        group
            .move_in(parts.fixture.child.id())
            .expect("fixture child joins the owned cgroup");
        let first = parts.slots[..512].to_vec();
        let scope = crate::scope::cgroup(&group.path).expect("retained cgroup scope");
        let mut engine = engine_over_counter_fixture_with_scope(&mut parts, first, scope);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        assert_eq!(session.counter_budgets(0).unwrap().endpoints.published, 512);
        // Cgroup growth stages through the same seam as PID growth.
        let full = parts.slots.clone();
        let fresh = full[512..].to_vec();
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            full,
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!((completed, failed), (7680, 0));
        assert!(
            partials.is_empty(),
            "clean growth marks no PARTIAL: {partials:?}"
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192
        );
        // One endpoint past the ceiling refuses atomically; the published
        // prefix stays intact.
        let mut past = parts.slots.clone();
        let mut last = parts.extra.clone();
        last.index = 8192;
        past.push(last);
        let fresh = past[8192..].to_vec();
        let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
            past[..8192].to_vec(),
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        plan.slots.push(past[8192].clone());
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!(completed, 0);
        assert_eq!(failed, 0);
        assert_eq!(partials.len(), 1);
        assert!(
            partials[0].contains("8193 endpoints exceed the 8192 counter ceiling"),
            "refusal states the budget in plain words with the counts: {}",
            partials[0]
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192,
            "the published prefix stays intact"
        );
        eprintln!("COUNTER_ENGINE_CGROUP_GROWTH published=8192 over_ceiling_partials=1");
        drop(session);
        drop(engine);
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven system growth to 8192, then an atomic over-ceiling refusal"]
    fn counter_engine_growth_system_counts_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_engine_growth_system_counts_multi_lp64",
            );
            return;
        }
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine =
            engine_over_counter_fixture_with_scope(&mut parts, first, crate::attach::Scope::System);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        // Foreign execs during start may have appended keys through real
        // discovery, so grow the CURRENT plan to the ceiling instead of
        // assuming the deterministic 512 prefix. Nothing processes
        // discovery between the manual applies below, so the over-ceiling
        // delta below is exact.
        let current = engine.plan().slots.clone();
        let high_water = current.len();
        assert!(
            (512..8192).contains(&high_water),
            "start stages the 512 prefix plus bounded foreign keys, got {high_water}"
        );
        let budgets = session.counter_budgets(0).unwrap();
        assert_eq!(
            budgets.endpoints.published + budgets.endpoints.holes,
            high_water,
            "every adopted slot staged exactly once"
        );
        let staged: std::collections::BTreeSet<_> = current
            .iter()
            .map(|slot| (slot.object, slot.file_offset))
            .collect();
        let mut candidate_slots = current;
        let mut fresh = Vec::new();
        for slot in &parts.slots {
            if candidate_slots.len() == 8192 {
                break;
            }
            if staged.contains(&(slot.object, slot.file_offset)) {
                continue;
            }
            let mut grown = slot.clone();
            grown.index = candidate_slots.len() as u32;
            candidate_slots.push(grown.clone());
            fresh.push(grown);
        }
        assert_eq!(
            candidate_slots.len(),
            8192,
            "the fixture holds the ceiling plus foreign headroom"
        );
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            candidate_slots,
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let fresh_len = fresh.len();
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!((completed, failed), (fresh_len, 0));
        let budgets = session.counter_budgets(0).unwrap();
        assert_eq!(
            budgets.endpoints.published + budgets.endpoints.holes,
            8192,
            "growth reaches the ceiling"
        );
        // One endpoint past the ceiling refuses atomically; the published
        // prefix stays intact. PARTIALs are cumulative, so the refusal
        // adds exactly one to whatever foreign applies marked. The budget
        // check precedes the key checks, so the PID-mirror plan refuses
        // with the budget token regardless of foreign keys.
        let mut past = parts.slots.clone();
        let mut last = parts.extra.clone();
        last.index = 8192;
        past.push(last);
        let fresh = past[8192..].to_vec();
        let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
            past[..8192].to_vec(),
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        plan.slots.push(past[8192].clone());
        let (completed, failed, over_partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!(completed, 0);
        assert_eq!(failed, 0);
        assert_eq!(
            over_partials.len(),
            partials.len() + 1,
            "the refusal adds exactly one PARTIAL: {over_partials:?} vs {partials:?}"
        );
        assert!(
            over_partials.last().is_some_and(
                |reason| reason.contains("8193 endpoints exceed the 8192 counter ceiling")
            ),
            "refusal states the budget in plain words with the counts: {over_partials:?}"
        );
        let budgets = session.counter_budgets(0).unwrap();
        assert_eq!(
            budgets.endpoints.published + budgets.endpoints.holes,
            8192,
            "the published prefix stays intact"
        );
        eprintln!("COUNTER_ENGINE_SYSTEM_GROWTH endpoints=8192 over_ceiling_delta=1");
        drop(session);
        drop(engine);
    }

    /// Parse the Singles stop estimate line the product prints into
    /// its link count and estimated seconds. Returns `None` when the
    /// line or either number is missing, so callers fail loudly instead
    /// of bounding against a guess.
    fn parse_singles_stop_estimate(text: &str) -> Option<(usize, u64)> {
        let line = text
            .lines()
            .find(|line| line.contains("probe links one at a time"))?;
        let links = line
            .split("closing ")
            .nth(1)?
            .split(" probe links")
            .next()?
            .trim()
            .parse::<usize>()
            .ok()?;
        let secs = line
            .split("about ")
            .nth(1)?
            .split(" s,")
            .next()?
            .trim()
            .parse::<u64>()
            .ok()?;
        Some((links, secs))
    }

    #[test]
    fn singles_stop_estimate_parser_reads_links_and_seconds() {
        // The product's exact estimate shape, plus the small historical
        // line from the detach tests.
        assert_eq!(
            parse_singles_stop_estimate(
                "p11scope: closing 8192 probe links one at a time (no batched uprobe detach on this kernel); about 410 s, progress follows\n"
            ),
            Some((8192, 410))
        );
        assert_eq!(
            parse_singles_stop_estimate(
                "p11scope: closing 40 probe links one at a time (no batched uprobe detach on this kernel); about 2 s, progress follows\n"
            ),
            Some((40, 2))
        );
        // A missing line or unparsable numbers refuse instead of guessing.
        assert_eq!(parse_singles_stop_estimate("no estimate here\n"), None);
        assert_eq!(
            parse_singles_stop_estimate(
                "p11scope: closing many probe links one at a time; about soon s, progress follows\n"
            ),
            None
        );
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Singles staging as root: Engine-driven Singles growth to 8192, then a stop that prints the one-at-a-time detach estimate"]
    fn counter_singles_stop_prints_detach_estimate_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_singles_stop_prints_detach_estimate_lp64",
            );
            return;
        }
        // Singles growth is backend selection, not a separate code path:
        // the same Engine seams stage and grow, and the stop reuses the
        // existing detach drive with no new machinery.
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Singles,
            )
            .unwrap();
        assert_eq!(session.counter_budgets(0).unwrap().endpoints.published, 512);
        let full = parts.slots.clone();
        let fresh = full[512..].to_vec();
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            full,
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!((completed, failed), (7680, 0));
        assert!(
            partials.is_empty(),
            "clean growth marks no PARTIAL: {partials:?}"
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192
        );
        // The detach estimate is a verbose diagnostic; enable it around the
        // driven stop (this privileged case runs in its own process).
        // The crate-wide guard also restores on panic.
        let _guard = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Verbose);
        let stop = std::time::Instant::now();
        let mut out = Vec::new();
        let detached = session.detach_producers_driven(|| false, &mut out);
        detached.unwrap();
        drop(_guard);
        let wall = stop.elapsed();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("closing ") && text.contains("probe links one at a time"),
            "Singles stop prints the detach estimate: {text:?}"
        );
        // The bound derives from the product's own estimate: twice the
        // printed seconds. Singles stops must be correct and finite and
        // disclosed, not fast; the factor keeps the finiteness check
        // while the estimate carries the rate.
        let (links, estimate_secs) = parse_singles_stop_estimate(&text)
            .expect("the printed estimate parses into a link count and seconds");
        let bound = std::time::Duration::from_secs(estimate_secs.saturating_mul(2));
        assert!(
            wall < bound,
            "Singles counter stop is finite: {links} links took {wall:?} against twice the printed {estimate_secs} s estimate"
        );
        eprintln!("COUNTER_SINGLES_STOP wall_ms={}", wall.as_millis());
        drop(session);
        drop(engine);
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven Multi stop prints no one-at-a-time detach estimate"]
    fn counter_multi_stop_prints_no_detach_estimate_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_multi_stop_prints_no_detach_estimate_lp64",
            );
            return;
        }
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        assert_eq!(session.counter_budgets(0).unwrap().endpoints.published, 512);
        let stop = std::time::Instant::now();
        let mut out = Vec::new();
        session.detach_producers_driven(|| false, &mut out).unwrap();
        let wall = stop.elapsed();
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains("probe links one at a time"),
            "Multi stop prints no detach estimate: {text:?}"
        );
        assert!(
            wall < std::time::Duration::from_secs(120),
            "Multi counter stop is finite and prompt, took {wall:?}"
        );
        eprintln!("COUNTER_MULTI_STOP_NO_ESTIMATE completed=1");
        drop(session);
        drop(engine);
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Singles staging as root: a second stop signal abandons a Singles counter detach promptly with the typed interruption"]
    fn counter_singles_stop_second_signal_abandons_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_singles_stop_second_signal_abandons_lp64",
            );
            return;
        }
        // The run_abandon_report harness shape at session level: the drive
        // runs on this thread while a second signal arrives from another,
        // and the drive returns the typed interruption instead of joining
        // the remaining closes.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Singles,
            )
            .unwrap();
        let grown = parts.slots[..2048].to_vec();
        let fresh = grown[512..].to_vec();
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            grown,
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let (completed, failed, _) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!((completed, failed), (1536, 0));
        let second = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&second);
        let signal = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            flag.store(true, Ordering::SeqCst);
        });
        // The one-shot estimate is a verbose diagnostic; enable it around the
        // driven stop (this privileged case runs in its own process).
        // The crate-wide guard also restores on panic.
        let _guard = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Verbose);
        let stop = std::time::Instant::now();
        let mut out = Vec::new();
        let error = session
            .detach_producers_driven(|| second.load(Ordering::SeqCst), &mut out)
            .unwrap_err();
        drop(_guard);
        let wall = stop.elapsed();
        signal.join().unwrap();
        assert!(
            error.is::<crate::attach::CleanupInterrupted>(),
            "second signal abandons with the typed interruption: {error:?}"
        );
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("probe links one at a time"),
            "the one-shot estimate still prints before abandonment: {text:?}"
        );
        assert!(
            wall < std::time::Duration::from_secs(30),
            "abandonment is prompt, took {wall:?}"
        );
        eprintln!(
            "COUNTER_SINGLES_ABANDON interrupted=1 wall_ms={}",
            wall.as_millis()
        );
        drop(session);
        drop(engine);
    }

    /// Engine-driven growth for one timing mode on Multi: stage the first
    /// 512, grow to the 8192 ceiling through the production apply path,
    /// then refuse one past the ceiling atomically with the prefix intact.
    /// At most 88 CPUs every mode affords the full 8192 ceiling.
    fn engine_timing_growth_cell(mode: CounterMode, marker: &str) {
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let mut session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(mode),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        assert_eq!(session.counter_budgets(0).unwrap().endpoints.published, 512);
        let full = parts.slots.clone();
        let fresh = full[512..].to_vec();
        let plan = crate::plan::AttachPlan::from_slots_with_policy(
            full,
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!((completed, failed), (7680, 0));
        assert!(
            partials.is_empty(),
            "clean growth marks no PARTIAL: {partials:?}"
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192
        );
        let mut past = parts.slots.clone();
        let mut last = parts.extra.clone();
        last.index = 8192;
        past.push(last);
        let fresh = past[8192..].to_vec();
        let mut plan = crate::plan::AttachPlan::from_slots_with_policy(
            past[..8192].to_vec(),
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        plan.slots.push(past[8192].clone());
        let (completed, failed, partials) = engine
            .apply_counter_growth_for_test(&mut session, plan, fresh, repin_counter_fixture(&parts))
            .unwrap();
        assert_eq!(completed, 0);
        assert_eq!(failed, 0);
        assert_eq!(partials.len(), 1);
        assert!(
            partials[0].contains("8193 endpoints exceed the 8192 counter ceiling"),
            "refusal states the budget in plain words with the counts: {}",
            partials[0]
        );
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            8192,
            "the published prefix stays intact"
        );
        eprintln!("{marker}");
        drop(session);
        drop(engine);
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven timestamps growth to 8192, then an atomic over-ceiling refusal"]
    fn counter_engine_growth_timestamps_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_engine_growth_timestamps_multi_lp64",
            );
            return;
        }
        engine_timing_growth_cell(
            CounterMode::Timestamps,
            "COUNTER_ENGINE_TIMESTAMPS_GROWTH published=8192 over_ceiling_partials=1",
        );
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: Engine-driven latency growth to 8192, then an atomic over-ceiling refusal"]
    fn counter_engine_growth_latency_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_engine_growth_latency_multi_lp64",
            );
            return;
        }
        engine_timing_growth_cell(
            CounterMode::Latency,
            "COUNTER_ENGINE_LATENCY_GROWTH published=8192 over_ceiling_partials=1",
        );
    }

    const SOFT1024_CHILD: &str = "P11SCOPE_A27_SOFT1024_CHILD";
    /// Marker the re-executed child prints after `body()` returns. The
    /// parent requires this line plus libtest's `1 passed`, so a child
    /// that merely exited 0 while filtered to nothing fails loudly.
    const SOFT1024_DONE_MARKER: &str = "P11SCOPE_SOFT1024_CHILD_DONE";

    /// The exact bytes the re-executed child prints after `body()` returns.
    /// The leading newline ends libtest's `--nocapture` progress line, so
    /// the marker stands on its own line for the parent's exact match.
    fn soft1024_child_marker_line(cell: &str) -> String {
        format!("\n{SOFT1024_DONE_MARKER} {cell}\n")
    }

    // rlim_t is 32-bit on ia32, so the u64 casts are needed off LP64.
    #[allow(clippy::unnecessary_cast)]
    fn soft_nofile() -> u64 {
        crate::test_support::isolation::FdLimitGuard::current().rlim_cur as u64
    }

    #[allow(clippy::unnecessary_cast)]
    fn hard_nofile() -> u64 {
        crate::test_support::isolation::FdLimitGuard::current().rlim_max as u64
    }

    #[allow(clippy::unnecessary_cast)]
    fn set_soft_nofile(soft: u64) -> crate::test_support::isolation::FdLimitGuard {
        crate::test_support::isolation::FdLimitGuard::set_soft(soft as libc::rlim_t)
    }

    /// Verifies a soft-1024 child's captured stdout: the child must have
    /// exited successfully, printed its done-marker line (proving `body()`
    /// ran to completion), and reported exactly one passed test. A
    /// skipped or filtered child (no marker, `0 passed`) fails.
    fn soft1024_child_output_ok(cell: &str, status_ok: bool, stdout: &str) -> bool {
        if !status_ok {
            return false;
        }
        let expected = format!("{SOFT1024_DONE_MARKER} {cell}");
        stdout.lines().any(|line| line == expected) && stdout.contains("1 passed")
    }

    /// Last `max` bytes of `s` on a character boundary, for bounded
    /// failure messages over captured child output.
    fn soft1024_tail(s: &str, max: usize) -> &str {
        let mut start = s.len().saturating_sub(max);
        while start < s.len() && !s.is_char_boundary(start) {
            start += 1;
        }
        &s[start..]
    }

    /// Runs `body` in a forked-off test child with a bounded watchdog, so a
    /// hung stage cannot hang the campaign. The child re-executes this exact
    /// ignored test with `SOFT1024_CHILD` set, runs `body`, then prints its
    /// done marker. The parent captures the child's output and requires the
    /// marker plus `1 passed`; a skipped or filtered child fails the parent.
    /// Child output stays small (one libtest summary plus the marker), so the
    /// parent reads the pipes after exit; a child that ever fills a pipe
    /// blocks into the watchdog and fails loudly instead of hanging.
    fn soft1024_cell(cell: &str, test: &str, deadline_secs: u64, body: impl FnOnce()) {
        if let Some(requested) = std::env::var_os(SOFT1024_CHILD) {
            if requested == cell {
                body();
                print!("{}", soft1024_child_marker_line(cell));
            }
            return;
        }
        struct Reaped(std::process::Child);
        impl Drop for Reaped {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }
        let start = std::time::Instant::now();
        let deadline = start + std::time::Duration::from_secs(deadline_secs);
        let mut child = Reaped(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    test,
                    "--ignored",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(SOFT1024_CHILD, cell)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let mut stdout = String::new();
                if let Some(mut pipe) = child.0.stdout.take() {
                    let _ = std::io::Read::read_to_string(&mut pipe, &mut stdout);
                }
                let mut stderr = String::new();
                if let Some(mut pipe) = child.0.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
                }
                assert!(
                    soft1024_child_output_ok(cell, status.success(), &stdout),
                    "soft-1024 cell {cell} failed: status={status} \
                     stdout_tail={:?} stderr_tail={:?}",
                    soft1024_tail(&stdout, 2000),
                    soft1024_tail(&stderr, 2000),
                );
                return;
            }
            if std::time::Instant::now() >= deadline {
                let pid = child.0.id();
                child.0.kill().unwrap();
                let status = child.0.wait().unwrap();
                panic!(
                    "soft-1024 watchdog expired: {cell}, owned_pid={pid}, \
                     elapsed={:?}, killed=true reaped=true status={status}",
                    start.elapsed()
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn soft1024_cell_rejects_child_that_ran_nothing() {
        // A child filtered to zero tests exits 0 with "0 passed"; the
        // parent must fail that, never pass vacuously. Uses a test name
        // that matches nothing, so the body can never run.
        let result = std::panic::catch_unwind(|| {
            soft1024_cell("probe-none", "this::test::does::not::exist", 60, || {
                panic!("the body must never run in a filtered child");
            });
        });
        assert!(
            result.is_err(),
            "a soft-1024 child that ran zero tests must fail the parent"
        );
    }

    #[test]
    fn soft1024_output_check_accepts_marker_and_one_passed() {
        let stdout = "running 1 test\ntest metrics::counter_reader::tests::cell ... ok\n\
            P11SCOPE_SOFT1024_CHILD_DONE raise\n\
            test result: ok. 1 passed; 0 failed; 0 ignored; finished in 0.01s\n";
        assert!(soft1024_child_output_ok("raise", true, stdout));
    }

    #[test]
    fn soft1024_output_check_rejects_skipped_or_filtered_child() {
        // The a2-7a root shape: exit 0, no marker, zero passed.
        let filtered = "running 1 test\ntest metrics::counter_reader::tests::cell ... ignored\n\
            test result: ok. 0 passed; 0 failed; 1 ignored; finished in 0.00s\n";
        assert!(!soft1024_child_output_ok("raise", true, filtered));
        // A failed child never passes, even with marker and count.
        let failed =
            "P11SCOPE_SOFT1024_CHILD_DONE raise\ntest result: FAILED. 0 passed; 1 failed\n";
        assert!(!soft1024_child_output_ok("raise", false, failed));
        // Marker without the passed count, and count without the marker.
        let uncounted = "P11SCOPE_SOFT1024_CHILD_DONE raise\n\
            test result: ok. 0 passed; 0 failed; 1 ignored\n";
        assert!(!soft1024_child_output_ok("raise", true, uncounted));
        let unmarked = "test result: ok. 1 passed; 0 failed; 0 ignored; finished in 0.01s\n";
        assert!(!soft1024_child_output_ok("raise", true, unmarked));
        // Another cell's marker does not satisfy this cell.
        let foreign = "P11SCOPE_SOFT1024_CHILD_DONE bypass\n\
            test result: ok. 1 passed; 0 failed; 0 ignored\n";
        assert!(!soft1024_child_output_ok("raise", true, foreign));
    }

    #[test]
    fn soft1024_marker_matches_on_its_own_nocapture_line() {
        // Under `--nocapture`, libtest prints `test <name> ... ` with no
        // trailing newline, so the child's marker bytes land on that
        // progress line unless they start their own. The parent keeps its
        // exact-line match, so the marker must match inside this stream.
        let progress = "test metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64 ... ";
        let stdout = format!(
            "running 1 test\n{progress}{}ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; finished in 0.01s\n",
            soft1024_child_marker_line("raise")
        );
        assert!(
            soft1024_child_output_ok("raise", true, &stdout),
            "the done marker must match exactly inside a nocapture stream: {stdout:?}"
        );
        // The interleaved root shape stays rejected: pinning the parent's
        // strictness is what makes the marker's own line load-bearing.
        let interleaved = format!(
            "running 1 test\n{progress}{SOFT1024_DONE_MARKER} raise\nok\n\ntest result: ok. 1 passed; 0 failed\n"
        );
        assert!(!soft1024_child_output_ok("raise", true, &interleaved));
    }

    #[test]
    fn soft1024_tail_stays_bounded_on_character_boundaries() {
        assert_eq!(soft1024_tail("abc", 2000), "abc");
        assert_eq!(soft1024_tail("abcdef", 3), "def");
        assert_eq!(soft1024_tail("aébc", 3), "bc");
        assert_eq!(soft1024_tail("", 2000), "");
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures, authorized native Multi staging as root, and a high hard RLIMIT_NOFILE: soft-1024 start raises through the Engine path"]
    fn counter_start_raises_nofile_from_soft_1024_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64",
            );
            return;
        }
        const TEST: &str =
            "metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64";
        let hard = hard_nofile();
        assert!(
            hard >= growth_fd_soft_floor(512),
            "the raise proves nothing without a high hard limit, got {hard}"
        );
        soft1024_cell("raise", TEST, 180, || {
            assert_eq!(hard_nofile(), hard);
            let _limit = set_soft_nofile(1024);
            assert_eq!(soft_nofile(), 1024);
            let mut parts = engine_counter_fixture();
            let first = parts.slots[..512].to_vec();
            let mut engine = engine_over_counter_fixture(&mut parts, first);
            assert_eq!(
                soft_nofile(),
                1024,
                "nothing raised before the Engine start"
            );
            let session = engine
                .start_session(
                    crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                    None,
                    crate::attach::BackendSelection::Multi,
                )
                .unwrap();
            // The raise happened inside the Engine start, before the first
            // staged link; this cell never runs capture tracking, so
            // Tracker::for_producer cannot have raised it.
            let raised = soft_nofile();
            assert!(
                raised > 1024,
                "the Engine start raised the soft limit, got {raised}"
            );
            assert_eq!(session.counter_budgets(0).unwrap().endpoints.published, 512);
            drop(session);
            drop(engine);
        });
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native BPF as root: soft-1024 direct preparation without the raise hits FD exhaustion"]
    fn counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64",
            );
            return;
        }
        use crate::attach::counter_banks::{BankPublication, BankRefusal, BankReservation};
        const TEST: &str = "metrics::counter_reader::tests::counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64";
        let hard = hard_nofile();
        assert!(
            hard >= growth_fd_soft_floor(512),
            "the bypass proves nothing without a high hard limit, got {hard}"
        );
        soft1024_cell("bypass", TEST, 180, || {
            let _limit = set_soft_nofile(1024);
            assert_eq!(soft_nofile(), 1024);
            let parts = engine_counter_fixture();
            // Direct preparation bypasses the start chain raise.
            let pool = SemanticResourcePool::reference_limit(2 * 1024 * 1024 * 1024);
            let cpus = aya::util::nr_cpus().unwrap();
            let base = BankReservation {
                retained_bytes: 128 * 1024 * 1024,
                transient_bytes: 64 * 1024 * 1024,
                metadata_bytes: 32 * 1024 * 1024,
                file_descriptors: cpus.checked_mul(4).unwrap() + 512,
            };
            // Embedded bytes, never staged OUT_DIR files: privileged cells
            // also run from a delivered binary (CI shards, Fedora live
            // hosts), where the build directory does not exist.
            let artifact =
                crate::attach::counter_banks::counter_object_for_mode(CounterMode::Counts);
            let scope = crate::attach::Scope::Pid(parts.fixture.child.id());
            let mut session =
                Session::prepare_counter_banks(&scope, artifact, base, &pool.reserver()).unwrap();
            let mut history = crate::plan::AttachPlan::from_slots_with_policy(
                parts.slots[..512].to_vec(),
                crate::plan::AdmissionPolicy::Counters(
                    crate::capacity::CounterBudget::new(8192).unwrap(),
                ),
            )
            .unwrap();
            let stage = stage_envelope_for_range(
                CounterMode::Counts,
                cpus,
                &history.slots,
                provider_copy_charge(&parts.pins, &history.slots),
                true,
            );
            match session.stage_counter_banks(&mut history, &parts.pins, stage, &pool.reserver()) {
                BankPublication::Refused(BankRefusal::BudgetExhausted {
                    resource,
                    needed,
                    available,
                }) => {
                    assert_eq!(resource, "file descriptors");
                    assert!(needed >= 1026, "first-512 FD demand, got {needed}");
                    assert_eq!(available, 1024);
                }
                other => panic!("bypassed stage must hit FD exhaustion, got {other:?}"),
            }
            assert_eq!(
                history.counter_consumed_end(),
                0,
                "FD refusal stages nothing"
            );
            drop(session);
        });
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: counter collection reads live and terminal rows"]
    fn counter_collection_reads_live_and_terminal_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_collection_reads_live_and_terminal_lp64",
            );
            return;
        }
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        // Legacy never consulted: this session attached zero Detailed
        // links (counter starts skip slot attach), so the Detailed maps
        // the legacy read needs do not exist on this object.
        assert!(crate::metrics::read(&session, engine.plan()).is_err());
        let mut collection = crate::metrics::CaptureCollection::new(Some(
            crate::metrics::CounterCaptureInputs::new(
                CounterMode::Counts,
                8192,
                65536,
                engine.counter_reserver(),
            ),
        ));
        parts.fixture.command("START");
        parts.fixture.expect("HELD 0");
        let live = collection
            .fresh(&session, engine.plan(), engine.pinned(), true)
            .unwrap();
        let reports = live.reports();
        assert_eq!(reports.len(), 512);
        let row = reports
            .iter()
            .find(|row| row.file_offset == parts.slots[0].file_offset)
            .unwrap();
        assert!(row.in_flight >= 1, "held call visible live: {row:?}");
        let _ = live.kernel_evidence();
        parts.fixture.command("RELEASE");
        parts.fixture.expect("RELEASED 0 0000000000000204");
        let terminal = collection
            .terminal(&session, engine.plan(), engine.pinned(), true)
            .unwrap();
        let reports = terminal.reports();
        assert_eq!(reports.len(), 512);
        let row = reports
            .iter()
            .find(|row| row.file_offset == parts.slots[0].file_offset)
            .unwrap();
        assert!(row.calls >= 1, "released call completed: {row:?}");
        let _ = terminal.kernel_evidence();
        drop(session);
        drop(engine);
    }

    /// Guard removing a CLI cell's `-o` report on success, so TMPDIR
    /// keeps no scratch. On panic the report stays and its path plus a
    /// bounded tail print, so the failure carries its evidence.
    struct RemoveReportOnDrop(std::path::PathBuf);

    impl Drop for RemoveReportOnDrop {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("counter CLI evidence kept at {}", self.0.display());
                for line in report_tail(&self.0) {
                    eprintln!("counter CLI report: {line}");
                }
                return;
            }
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Bounded report tail for failure evidence: the last 40 lines
    /// within 8 KiB.
    fn report_tail(path: &std::path::Path) -> Vec<String> {
        const MAX_LINES: usize = 40;
        const MAX_BYTES: usize = 8192;
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => return vec![format!("<report unreadable: {error}>")],
        };
        let mut lines: Vec<&str> = text.lines().collect();
        if lines.len() > MAX_LINES {
            lines.drain(..lines.len() - MAX_LINES);
        }
        let mut bytes = 0;
        let mut kept = Vec::new();
        for line in lines.into_iter().rev() {
            if bytes + line.len() + 1 > MAX_BYTES {
                break;
            }
            bytes += line.len() + 1;
            kept.push(line.to_string());
        }
        kept.reverse();
        kept
    }

    /// Row-0 liveness predicate for the CLI cells' `-o` JSON: the held call
    /// spans live nanoseconds, so cumulative total and max are both nonzero.
    /// A bare `total >= max` passes on all-zero timing and would hide a BPF
    /// clock or collection zeroing on this path.
    fn held_timing_is_live(total: u64, max: u64) -> bool {
        total > 0 && max > 0
    }

    #[test]
    fn held_timing_predicate_rejects_all_zero_timing() {
        assert!(!held_timing_is_live(0, 0));
        assert!(!held_timing_is_live(5, 0));
        assert!(!held_timing_is_live(0, 5));
        assert!(held_timing_is_live(1, 1));
        assert!(held_timing_is_live(9, 4));
    }

    /// CLI-shaped counter capture for one mode: real parsed argv → the real
    /// `capture_policy` → the injected Engine over the counter fixture →
    /// the real session start → the real profile loop to `-o` JSON, whose
    /// numbers must equal the workload ledger exactly. Only discovery is
    /// injected (the fixture provider exports no PKCS#11 surface for real
    /// discovery); everything from parsed args to rendered bytes is
    /// production. The transcript runs after the probes attach but before
    /// the loop: the terminal read is cumulative, so pre-loop calls land
    /// exactly with no threads and no timing dependence. Module attribution
    /// is not pinned here (injected discovery carries no discovery
    /// evidence); discovery cells own it.
    fn counter_cli_capture_cell(mode: CounterMode) {
        counter_cli_capture_cell_with_selection(mode, None);
    }

    /// The CLI cell plus an optional 6.15 `--select-endpoint`: the same
    /// real path with the selection riding argv into the loop. When a
    /// name is given, the terminal document must also carry the additive
    /// `selected_detail` envelope with the genuine live-plan resolution
    /// (slot, names, file offset — never process identity) plus the
    /// honest host-composition seam refusal — while the aggregate still
    /// equals the workload ledger exactly, so selection adds no
    /// duplicate counts.
    fn counter_cli_capture_cell_with_selection(mode: CounterMode, select: Option<&str>) {
        let parts = engine_counter_fixture();
        counter_cli_capture_cell_with_selection_inner(mode, select, parts);
    }

    /// The CLI cell over owned `cc`-built fixtures instead of the
    /// prebuilt env inputs: the same real path once the owned binaries
    /// exist on disk (the tempdir outlives the capture).
    fn counter_cli_capture_cell_with_selection_owned(mode: CounterMode, select: Option<&str>) {
        let owned = build_owned_growth_fixtures();
        let parts = engine_counter_fixture_from(&owned.provider, &owned.workload);
        counter_cli_capture_cell_with_selection_inner(mode, select, parts);
    }

    fn counter_cli_capture_cell_with_selection_inner(
        mode: CounterMode,
        select: Option<&str>,
        mut parts: EngineCounterFixture,
    ) {
        const STAGED: usize = 512;
        let first = parts.slots[..STAGED].to_vec();
        let offsets: Vec<u64> = first.iter().map(|slot| slot.file_offset).collect();
        let pid = parts.fixture.child.id();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        // Real argv, exactly as a user runs it (the workload PID and the
        // `-o` path are the only runtime values).
        let out_path = std::env::temp_dir().join(format!(
            "p11scope-counter-cli-{}{}-{}.json",
            mode.name(),
            if select.is_some() { "-sel" } else { "" },
            std::process::id()
        ));
        let _cleanup = RemoveReportOnDrop(out_path.clone());
        let pid_text = pid.to_string();
        let out_text = out_path.to_string_lossy().into_owned();
        let mut argv = vec![
            "profile",
            "--pid",
            pid_text.as_str(),
            "--mode",
            "metrics",
            "--counter-mode",
            mode.name(),
            "--attach-backend",
            "multi",
            "--duration",
            "3s",
            "-o",
            out_text.as_str(),
        ];
        if let Some(name) = select {
            argv.extend(["--select-endpoint", name]);
        }
        let Ok(crate::cli::Command::Profile(capture_args)) = crate::cli::parse(argv) else {
            panic!("counter argv must parse as a profile capture");
        };
        assert_eq!(capture_args.select_endpoint.as_deref(), select);
        assert_eq!(capture_args.counter_mode, Some(mode));
        assert!(capture_args.metrics);
        assert_eq!(
            capture_args.attach_backend,
            crate::attach::BackendSelection::Multi
        );
        let policy = crate::run::capture_policy(
            capture_args.kind,
            capture_args.metrics,
            capture_args.unsafe_requested,
            capture_args.counter_mode,
            capture_args.track_short_lived,
            capture_args.select_endpoint.as_deref(),
        )
        .expect("counter argv builds its policy");
        assert_eq!(policy, crate::attach::CapturePolicy::Counter(mode));
        let mut session = engine
            .start_session(policy, capture_args.ring_bytes, capture_args.attach_backend)
            .expect("counter session starts");
        assert_eq!(
            session.counter_budgets(0).unwrap().endpoints.published,
            STAGED
        );
        parts.fixture.command("START");
        parts.fixture.expect("HELD 0");
        parts.fixture.command("RUN 0 512");
        parts.fixture.expect("RAN 0 512");
        let hot = format!("HOT_RV 511 {:016x} 3", 0x2_0000_0204u64);
        parts.fixture.command(&hot);
        parts.fixture.expect(&hot);
        parts.fixture.command("RELEASE");
        parts.fixture.expect("RELEASED 0 0000000000000204");
        let ledger = parts.fixture.ledger();
        assert_eq!(
            ledger.hot,
            Some(GrowthHotRange {
                index: 511,
                first: 0x2_0000_0204,
                count: 3,
                completed: 3,
            })
        );
        let scope = crate::attach::Scope::Pid(pid);
        let duration = capture_args.duration.expect("parsed duration");
        drop(
            crate::run::run_profile_loop_for_test(
                &mut engine,
                &mut session,
                &scope,
                policy,
                duration,
                &out_path,
                select,
            )
            .expect("profile loop completes"),
        );
        let text = std::fs::read_to_string(&out_path).expect("-o report exists");
        let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(document["schema"], "p11scope/observed-profile/v3-metrics");
        assert_eq!(document["lane"], "metrics");
        assert_eq!(document["capture"]["mode"], "metrics");
        assert_eq!(document["capture"]["scope"], "pid");
        let collection = &document["evidence"]["counter_collection"];
        assert_eq!(collection["mode"], mode.name());
        assert_eq!(collection["status"], "fresh");
        assert_eq!(collection["health"]["saturated"], false);
        assert_eq!(collection["health"]["contended"], false);
        assert_eq!(collection["discontinuity"], false);
        assert!(collection["failure"].is_null());
        let functions = document["functions"].as_array().expect("functions array");
        assert_eq!(functions.len(), STAGED);
        let by_offset: std::collections::BTreeMap<u64, &serde_json::Value> = functions
            .iter()
            .map(|function| {
                (
                    function["target"]["file_offset"].as_u64().unwrap(),
                    function,
                )
            })
            .collect();
        assert_eq!(by_offset.len(), STAGED, "distinct reported offsets");
        for (index, offset) in offsets.iter().enumerate() {
            let function = by_offset[offset];
            let row = ledger.rows[index];
            assert_eq!(
                function["names"],
                serde_json::json!([format!("counter_bank_growth_e{index:04x}")]),
                "row {index} names"
            );
            assert_eq!(
                function["calls"].as_u64().unwrap(),
                row.returned,
                "row {index}"
            );
            assert_eq!(
                function["errors"].as_u64().unwrap(),
                row.errors,
                "row {index}"
            );
            assert_eq!(
                function["pending_returns"].as_u64().unwrap(),
                row.rvs[1],
                "row {index}"
            );
            assert_eq!(
                function["in_flight"].as_u64().unwrap(),
                row.entered - row.returned,
                "row {index}"
            );
            let expected_rvs = ledger.rv_counts(index);
            let actual_rvs = function["rv_counts"].as_object().expect("rv map");
            assert_eq!(actual_rvs.len(), expected_rvs.len(), "row {index} rv keys");
            for (rv, count) in &expected_rvs {
                let key = format!("0x{rv:016x}");
                assert_eq!(actual_rvs[key.as_str()], *count, "row {index} rv {rv:#x}");
            }
            match mode {
                CounterMode::Counts => {
                    assert!(function["latency_ns"].is_null(), "row {index}");
                }
                CounterMode::Timestamps => {
                    let latency = &function["latency_ns"];
                    assert_eq!(latency["approximate"], false, "row {index}");
                    assert!(
                        latency["p50"].is_null()
                            && latency["p95"].is_null()
                            && latency["p99"].is_null(),
                        "row {index}"
                    );
                    let total = latency["total"].as_u64().unwrap();
                    let max = latency["max"].as_u64().unwrap();
                    assert!(total >= max, "row {index}");
                    // Row 0 was held from START to RELEASE across several
                    // fixture round-trips: it provably spans live
                    // nanoseconds, so both values are nonzero (mirrors
                    // `assert_held_timing` through the `-o` JSON path).
                    if index == 0 {
                        assert!(
                            held_timing_is_live(total, max),
                            "row 0 held call carries live timing"
                        );
                    }
                }
                CounterMode::Latency => {
                    let latency = &function["latency_ns"];
                    assert_eq!(latency["approximate"], true, "row {index}");
                    let total = latency["total"].as_u64().unwrap();
                    let max = latency["max"].as_u64().unwrap();
                    assert!(total >= max, "row {index}");
                    // Row 0 was held from START to RELEASE across several
                    // fixture round-trips: it provably spans live
                    // nanoseconds, so both values are nonzero (mirrors
                    // `assert_held_timing` through the `-o` JSON path).
                    if index == 0 {
                        assert!(
                            held_timing_is_live(total, max),
                            "row 0 held call carries live timing"
                        );
                    }
                    for quantile in ["p50", "p95", "p99"] {
                        let percentile = latency[quantile]
                            .as_u64()
                            .unwrap_or_else(|| panic!("row {index} {quantile} present"));
                        assert!(percentile <= max, "row {index} {quantile}");
                    }
                }
            }
        }
        if let Some(name) = select {
            // K0: the selection resolved against the live plan (slot 7
            // of the staged 512) and the window opened after the
            // transcript, so the idle window renders explicit zeros:
            // the transcript stays in the aggregate above (exact) and
            // out of the windowed detail.
            let selected = &document["evidence"]["selected_detail"];
            let record = &selected["selection"];
            assert_eq!(record["endpoint"], serde_json::json!(name));
            assert_eq!(record["slot"], serde_json::json!(7));
            assert_eq!(record["file_offset"], serde_json::json!(offsets[7]));
            assert_eq!(record["names"], serde_json::json!([name]));
            assert!(
                record.get("refusal").is_none(),
                "the idle window succeeds: {record:?}"
            );
            let record_map = record.as_object().expect("selection is an object");
            assert!(
                record_map.get("original_pid").is_none(),
                "no raw PID publishes: {record_map:?}"
            );
            assert_eq!(
                record_map.len(),
                4,
                "resolved selection carries exactly its closed keys: {record_map:?}"
            );
            assert_eq!(selected["events"], serde_json::json!([]));
            assert!(selected.get("lineage").is_none(), "K0 joins no lineage");
            let aggregate = selected.get("aggregate").expect("window aggregate renders");
            assert_eq!(aggregate["seq_before"], serde_json::json!(1));
            assert_eq!(aggregate["seq_after"], serde_json::json!(2));
            let aggregate_rows = aggregate["rows"].as_array().expect("aggregate rows");
            assert_eq!(aggregate_rows.len(), STAGED);
            for (index, row) in aggregate_rows.iter().enumerate() {
                assert_eq!(row["entered"], serde_json::json!(0), "row {index} idle");
                assert_eq!(row["returned"], serde_json::json!(0), "row {index} idle");
                assert_eq!(row["errors"], serde_json::json!(0), "row {index} idle");
            }
            let detail = selected.get("detail").expect("window detail renders");
            assert_eq!(detail["scope"], serde_json::json!("detail"));
            assert_eq!(detail["mode"], serde_json::json!(mode.name()));
            assert!(
                detail["detail_generation"].as_u64().is_some(),
                "detail names its broad generation"
            );
            let detail_rows = detail["rows"].as_array().expect("detail rows");
            assert_eq!(
                detail_rows.len(),
                1,
                "Detail carries only the selected slot"
            );
            assert_eq!(detail_rows[0]["slot"], serde_json::json!(7));
            assert_eq!(detail_rows[0]["entered"], serde_json::json!(0));
            assert_eq!(detail_rows[0]["returned"], serde_json::json!(0));
            assert_eq!(detail_rows[0]["errors"], serde_json::json!(0));
            assert_eq!(
                detail_rows[0], aggregate_rows[7],
                "Detail equals the aggregate cells for the slot"
            );
        } else {
            // No `--select-endpoint`: the report carries no
            // `selected_detail` key at all — the envelope's presence
            // is exactly the flag's presence.
            assert!(
                document["evidence"].get("selected_detail").is_none(),
                "no flag means no selected_detail envelope"
            );
        }
        parts.fixture.command("QUIT");
        parts.fixture.expect("DONE 512");
        parts.fixture.wait_after_done();
        drop(session);
        drop(engine);
        eprintln!(
            "COUNTER_CLI_{} functions={} status=fresh",
            mode.name().to_uppercase(),
            STAGED
        );
    }

    #[test]
    #[ignore = "requires cc-built owned LP64 growth fixtures and authorized native Multi staging as root: profile --counter-mode counts to -o JSON with exact workload-ledger numbers"]
    fn counter_cli_profile_counts_matches_workload_ledger_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_cli_profile_counts_matches_workload_ledger_lp64",
            );
            return;
        }
        counter_cli_capture_cell_with_selection_owned(CounterMode::Counts, None);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures and authorized native Multi staging as root: profile --counter-mode timestamps to -o JSON with exact workload-ledger numbers"]
    fn counter_cli_profile_timestamps_matches_workload_ledger_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_cli_profile_timestamps_matches_workload_ledger_lp64",
            );
            return;
        }
        counter_cli_capture_cell(CounterMode::Timestamps);
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures and authorized native Multi staging as root: profile --counter-mode latency to -o JSON with exact workload-ledger numbers"]
    fn counter_cli_profile_latency_matches_workload_ledger_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_cli_profile_latency_matches_workload_ledger_lp64",
            );
            return;
        }
        counter_cli_capture_cell(CounterMode::Latency);
    }

    #[test]
    #[ignore = "requires cc-built owned LP64 growth fixtures and authorized native Multi staging as root: K0 profile --select-endpoint counts to -o JSON with live-plan resolution, exact workload-ledger aggregate and explicit zero-call detail"]
    fn selected_detail_cli_profile_counts_resolves_live_plan_and_conserves_aggregate_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::selected_detail_cli_profile_counts_resolves_live_plan_and_conserves_aggregate_lp64",
            );
            return;
        }
        counter_cli_capture_cell_with_selection_owned(
            CounterMode::Counts,
            Some("counter_bank_growth_e0007"),
        );
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures as root: 6.15 selection stage against the live plan refuses system scope by name"]
    fn selected_detail_system_scope_refuses_live_plan_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::selected_detail_system_scope_refuses_live_plan_lp64",
            );
            return;
        }
        // The system neighbor: the same live plan the positive
        // resolves against refuses a system scope by name — no slot,
        // no original, aggregate untouched (there is no capture here
        // to disturb). The engine arms pid-scoped as in the CLI cell;
        // only the plan's live names matter to the stage. The session
        // starts first as in production: session start re-admits the
        // injected plan under the Counters policy, and the stage reads
        // the plan post-start like the capture loop does.
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        let session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .expect("counter session starts");
        let mut ledger = crate::metrics::selected_detail_driver::SelectionLedger::new();
        let resolved = crate::metrics::selected_detail_driver::run_metrics_selection_stage(
            "counter_bank_growth_e0007",
            engine.plan(),
            &crate::attach::Scope::System,
            None,
            &mut ledger,
        );
        assert!(
            resolved.is_none(),
            "system scope never resolves one original"
        );
        let composed = crate::metrics::selected_detail_driver::with_selected_detail(
            serde_json::json!({"evidence": {}}),
            &ledger,
        );
        let record = &composed["evidence"]["selected_detail"]["selection"];
        assert_eq!(
            record["endpoint"],
            serde_json::json!("counter_bank_growth_e0007")
        );
        assert_eq!(
            record["refusal"],
            serde_json::json!("promotion_scope_unsupported")
        );
        assert!(record.get("slot").is_none());
        assert!(record.get("original_pid").is_none());
        assert_eq!(
            record.as_object().expect("selection is an object").len(),
            2,
            "unresolved selection carries exactly its closed keys: {record:?}"
        );
        // No transcript ran: the session and engine drop, and the owned
        // fixture drops (kill/reap) with the parts.
        drop(session);
        drop(engine);
    }

    /// Marker the owned child writes: must live where the
    /// privilege-dropped child can create it, like the other owned-run
    /// cells (CARGO_TARGET_TMPDIR), never under a root-owned TMPDIR.
    /// `None` when the lookup has no CARGO_TARGET_TMPDIR: there is no
    /// TMPDIR fallback.
    fn counter_cli_run_marker_path_from(
        lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
        id: u32,
    ) -> Option<std::path::PathBuf> {
        lookup("CARGO_TARGET_TMPDIR").map(|base| {
            std::path::PathBuf::from(base).join(format!("p11scope-counter-run-{id}.marker"))
        })
    }

    /// The runner sets CARGO_TARGET_TMPDIR to an owned-child-writable
    /// dir for this cell (cargo sets it only while compiling
    /// integration tests, never for this lib test at run time).
    fn counter_cli_run_marker_path(id: u32) -> std::path::PathBuf {
        counter_cli_run_marker_path_from(|name| std::env::var_os(name), id)
            .expect("CARGO_TARGET_TMPDIR for owned-child marker")
    }

    #[test]
    fn counter_cli_run_marker_is_owned_child_writable() {
        let id = 424242;
        let lookup = |name: &str| match name {
            "CARGO_TARGET_TMPDIR" => Some(std::ffi::OsString::from("/owned/target/tmp")),
            "TMPDIR" => Some(std::ffi::OsString::from("/root-only")),
            _ => None,
        };
        let path = counter_cli_run_marker_path_from(lookup, id).expect("marker path");
        assert!(
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(&id.to_string())),
            "marker stays pid-unique: {}",
            path.display()
        );
        assert_eq!(
            path.parent(),
            Some(std::path::Path::new("/owned/target/tmp")),
            "marker must live in the owned-child-writable target tmpdir, not TMPDIR"
        );
        let no_target_tmpdir = |name: &str| match name {
            "TMPDIR" => Some(std::ffi::OsString::from("/root-only")),
            _ => None,
        };
        assert_eq!(
            counter_cli_run_marker_path_from(no_target_tmpdir, id),
            None,
            "without CARGO_TARGET_TMPDIR the marker never falls back to TMPDIR"
        );
    }

    /// CLI-shaped counter `run`: real parsed argv → the real owned-child run
    /// to `-o` JSON. The owned workload maps no provider, so the capture
    /// attaches to zero endpoints; the run-specific delta under test is the
    /// owned child through session preparation with a Counter policy, which
    /// the profile cells never drive. The child proves it ran (marker plus
    /// exact exit status) and the document proves the counter measurement
    /// ran (counts collection, fresh, no functions).
    #[test]
    #[ignore = "requires authorized native Multi staging as root: run --counter-mode counts with an owned child to -o JSON"]
    fn counter_cli_run_counts_with_owned_child_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64",
            );
            return;
        }
        let mode = CounterMode::Counts;
        let id = std::process::id();
        let out_path = std::env::temp_dir().join(format!("p11scope-counter-run-{id}.json"));
        let _cleanup = RemoveReportOnDrop(out_path.clone());
        let marker_path = counter_cli_run_marker_path(id);
        let _marker_cleanup = RemoveReportOnDrop(marker_path.clone());
        let out_text = out_path.to_string_lossy().into_owned();
        let marker_text = marker_path.to_string_lossy().into_owned();
        let script = format!("printf ran > '{marker_text}'");
        let argv = [
            "run",
            "--mode",
            "metrics",
            "--counter-mode",
            mode.name(),
            "--attach-backend",
            "multi",
            "-o",
            out_text.as_str(),
            "--",
            "/bin/sh",
            "-c",
            script.as_str(),
        ];
        let Ok(crate::cli::Command::Run(run_args)) = crate::cli::parse(argv) else {
            panic!("counter run argv must parse as an owned run");
        };
        assert_eq!(run_args.counter_mode, Some(mode));
        assert!(run_args.metrics);
        assert_eq!(
            run_args.attach_backend,
            crate::attach::BackendSelection::Multi
        );
        let policy = crate::run::capture_policy(
            run_args.kind,
            run_args.metrics,
            run_args.unsafe_requested,
            run_args.counter_mode,
            run_args.track_short_lived,
            run_args.select_endpoint.as_deref(),
        )
        .expect("counter run argv builds its policy");
        assert_eq!(policy, crate::attach::CapturePolicy::Counter(mode));
        let outcome = crate::run::run_owned(&run_args).expect("owned counter run completes");
        assert_eq!(outcome.child_exit_code, Some(0));
        assert!(!outcome.child_still_running);
        assert!(marker_path.is_file(), "the observed command never ran");
        let text = std::fs::read_to_string(&out_path).expect("-o report exists");
        let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(document["schema"], "p11scope/observed-profile/v3-metrics");
        assert_eq!(document["lane"], "metrics");
        assert_eq!(document["capture"]["mode"], "metrics");
        // Owned runs capture the command's tree in a dedicated cgroup,
        // so the report scope is cgroup, never the child pid.
        assert_eq!(document["capture"]["scope"], "cgroup");
        let collection = &document["evidence"]["counter_collection"];
        assert_eq!(collection["mode"], mode.name());
        assert_eq!(collection["status"], "fresh");
        assert_eq!(collection["health"]["saturated"], false);
        assert_eq!(collection["health"]["contended"], false);
        assert_eq!(collection["discontinuity"], false);
        assert!(collection["failure"].is_null());
        let functions = document["functions"].as_array().expect("functions array");
        assert!(functions.is_empty(), "zero endpoints, zero functions");
        // Non-counter twin: the same owned workload without
        // --counter-mode must reach the same verdict and kernel
        // control evidence (the counter verdict is the plain verdict).
        let twin_id = id.wrapping_add(1);
        let twin_out = std::env::temp_dir().join(format!("p11scope-counter-run-{twin_id}.json"));
        let _twin_cleanup = RemoveReportOnDrop(twin_out.clone());
        let twin_marker = counter_cli_run_marker_path(twin_id);
        let _twin_marker_cleanup = RemoveReportOnDrop(twin_marker.clone());
        let twin_out_text = twin_out.to_string_lossy().into_owned();
        let twin_marker_text = twin_marker.to_string_lossy().into_owned();
        let twin_script = format!("printf ran > '{twin_marker_text}'");
        let twin_argv = [
            "run",
            "--mode",
            "metrics",
            "--attach-backend",
            "multi",
            "-o",
            twin_out_text.as_str(),
            "--",
            "/bin/sh",
            "-c",
            twin_script.as_str(),
        ];
        let Ok(crate::cli::Command::Run(twin_args)) = crate::cli::parse(twin_argv) else {
            panic!("twin run argv must parse as an owned run");
        };
        assert_eq!(twin_args.counter_mode, None);
        let twin_outcome = crate::run::run_owned(&twin_args).expect("owned twin run completes");
        assert_eq!(twin_outcome.child_exit_code, Some(0));
        assert!(!twin_outcome.child_still_running);
        assert!(twin_marker.is_file(), "the twin command never ran");
        let twin_text = std::fs::read_to_string(&twin_out).expect("twin -o report exists");
        let twin: serde_json::Value = serde_json::from_str(&twin_text).expect("valid twin JSON");
        assert_eq!(twin["schema"], "p11scope/observed-profile/v3-metrics");
        assert_eq!(
            document["evidence"]["completeness"], twin["evidence"]["completeness"],
            "counter and plain runs must agree on completeness"
        );
        assert_eq!(
            document["evidence"]["kernel_control"], twin["evidence"]["kernel_control"],
            "counter and plain runs must agree on kernel control"
        );
        eprintln!("COUNTER_CLI_RUN child=0 functions=0 status=fresh");
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures, validated timestamps format2 object, functional kernel Multi attachment, and authorized native Multi staging"]
    fn counter_bank_session_boundary_511_512_timestamps_growth_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_timestamps_growth_lp64",
            );
            return;
        }
        native_growth_population_with_backend_and_mode(
            513,
            crate::attach::AttachBackend::Multi,
            CounterMode::Timestamps,
        );
    }

    #[test]
    #[ignore = "requires LP64 counter-bank-growth fixtures, validated latency format2 object, functional kernel Multi attachment, and authorized native Multi staging"]
    fn counter_bank_session_boundary_511_512_latency_growth_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_latency_growth_lp64",
            );
            return;
        }
        native_growth_population_with_backend_and_mode(
            513,
            crate::attach::AttachBackend::Multi,
            CounterMode::Latency,
        );
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, validated timestamps format2 object, and separate FD/memory/native admission for 8192 distinct timestamp endpoints after the boundary pilot"]
    fn counter_bank_session_useful_8192_timestamps_growth_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_useful_8192_timestamps_growth_multi_lp64",
            );
            return;
        }
        native_growth_population_with_backend_and_mode(
            8192,
            crate::attach::AttachBackend::Multi,
            CounterMode::Timestamps,
        );
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures, validated latency format2 object, and separate FD/memory/native admission for 8192 distinct latency endpoints after the boundary pilot"]
    fn counter_bank_session_useful_8192_latency_growth_multi_lp64() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            crate::attach::counter_banks::assert_counter_build_omitted_twin(
                "metrics::counter_reader::tests::counter_bank_session_useful_8192_latency_growth_multi_lp64",
            );
            return;
        }
        native_growth_population_with_backend_and_mode(
            8192,
            crate::attach::AttachBackend::Multi,
            CounterMode::Latency,
        );
    }

    // ---- selected-detail toggle (A2.8, R5) ----

    /// Scripted cumulative sample with explicit row counts: the reader
    /// seam for collector behavior across a detail window (cadence,
    /// failure and replacement are all collector-side).
    fn toggle_scripted(
        entered: [u64; 2],
        returned: [u64; 2],
        errors: [u64; 2],
        rvs: [[u64; 3]; 2],
    ) -> Scripted {
        let mut stats = BTreeMap::new();
        for (slot, ((entered, returned), errors)) in
            entered.into_iter().zip(returned).zip(errors).enumerate()
        {
            stats.insert(
                slot as u32,
                vec![
                    SlotStats {
                        entered,
                        returned,
                        errors,
                        total_ns: 10 * returned,
                        max_ns: if returned == 0 { 0 } else { 10 },
                        buckets: [0; 32],
                    },
                    SlotStats::ZERO,
                ],
            );
        }
        let mut rv_list = Vec::new();
        for (slot, counts) in rvs.into_iter().enumerate() {
            for (rv, count) in [0, HIGH_RV, u64::MAX].into_iter().zip(counts) {
                rv_list.push((key(slot as u32, rv), [count, 0]));
            }
        }
        Scripted {
            mode: CounterMode::Counts,
            cpus: 2,
            stats,
            rvs: rv_list,
            rv_lookup: None,
            published: None,
            health: CounterHealth::default(),
            kernel: KernelEvidence::default(),
            routing: None,
            fault_bits: 0,
            fail: None,
            accesses: Cell::new(0),
            rv_reads: Cell::new(0),
            clocks: [Some(10), Some(20)],
            clock_reads: Cell::new(0),
        }
    }

    #[test]
    fn counter_detail_two_collectors_telescope_across_window() {
        // Parent §2 collectors clause: A reads every sample, B reads a
        // sparse cadence with one injected scrape failure; after
        // settlement both telescopes equal terminal-minus-baseline, and
        // a replacement generation discontinues without cross-deltas.
        let pool = test_pool();
        let mut a = CounterCollector::new(LIMITS, pool.reserver());
        let mut b = CounterCollector::new(LIMITS, pool.reserver());
        let generation = NonZeroU64::new(7).unwrap();
        let r0 = toggle_scripted([3, 1], [5, 1], [1, 0], [[2, 1, 2], [1, 0, 0]]);
        let r1 = toggle_scripted([5, 2], [7, 2], [1, 0], [[3, 2, 2], [2, 0, 0]]);
        let r2 = toggle_scripted([8, 2], [9, 2], [2, 0], [[4, 2, 3], [2, 0, 0]]);
        let read = |sample: &Scripted, gen_id| {
            acquire(sample, gen_id, &plan(), LIMITS, &pool.reserver()).unwrap()
        };
        assert_eq!(
            a.observe(Ok(read(&r0, generation))),
            CounterObservation::Initial
        );
        assert_eq!(
            b.observe(Ok(read(&r0, generation))),
            CounterObservation::Initial
        );
        let CounterObservation::Advanced { deltas: a1, .. } = a.observe(Ok(read(&r1, generation)))
        else {
            panic!("A advances across its first span");
        };
        assert_eq!((a1[0].entered, a1[0].returned, a1[0].errors), (2, 2, 0));
        // B skips the middle sample, then fails one scrape: neither its
        // baseline nor its generation moves.
        assert_eq!(
            b.observe(Err(ReadStage::Budget)),
            CounterObservation::ReadFailed(ReadStage::Budget)
        );
        assert!(b.current().is_some(), "a failed scrape keeps its baseline");
        let CounterObservation::Advanced { deltas: a2, .. } = a.observe(Ok(read(&r2, generation)))
        else {
            panic!("A advances across its second span");
        };
        assert_eq!((a2[0].entered, a2[0].returned, a2[0].errors), (3, 2, 1));
        let CounterObservation::Advanced { deltas: b_span, .. } =
            b.observe(Ok(read(&r2, generation)))
        else {
            panic!("B advances across its skipped span");
        };
        // B skipped a read and failed a scrape, yet its single span
        // equals A's summed spans equals terminal-minus-baseline.
        for (index, delta) in b_span.iter().enumerate() {
            let pair = &a1[index];
            let latter = &a2[index];
            assert_eq!(
                (delta.entered, delta.returned, delta.errors),
                (
                    pair.entered + latter.entered,
                    pair.returned + latter.returned,
                    pair.errors + latter.errors
                ),
                "row {index} telescopes across the skipped read"
            );
            let mut both = BTreeMap::new();
            for (rv, count) in pair.rv_counts.iter().chain(latter.rv_counts.iter()) {
                *both.entry(*rv).or_insert(0) += count;
            }
            assert_eq!(delta.rv_counts, both, "row {index} RVs telescope");
        }
        assert_eq!((b_span[0].entered, b_span[0].returned), (5, 4));
        // Session replacement: both collectors discontinue with no
        // cross-generation delta, then telescope again within the new
        // generation.
        let next = NonZeroU64::new(8).unwrap();
        let r3 = toggle_scripted([1, 0], [1, 0], [0, 0], [[1, 0, 0], [0, 0, 0]]);
        let r4 = toggle_scripted([4, 1], [3, 1], [1, 0], [[2, 1, 0], [1, 0, 0]]);
        for collector in [&mut a, &mut b] {
            assert_eq!(
                collector.observe(Ok(read(&r3, next))),
                CounterObservation::GenerationChanged {
                    previous: 7,
                    current: 8
                }
            );
            let CounterObservation::Advanced { deltas, .. } =
                collector.observe(Ok(read(&r4, next)))
            else {
                panic!("the new generation telescopes");
            };
            assert_eq!((deltas[0].entered, deltas[0].returned), (3, 2));
        }
    }

    #[test]
    fn counter_detail_generation_change_reports_discontinuity_without_merge() {
        // "Never summed" at the reader seam: a detail-generation read
        // observed on a broad collector reports GenerationChanged with
        // no cross-delta; an independent detail collector telescopes on
        // its own stream. Broad and detail rows never add together.
        let pool = test_pool();
        let broad_gen = NonZeroU64::new(7).unwrap();
        let detail_gen = NonZeroU64::new(9).unwrap();
        let mut broad = CounterCollector::new(LIMITS, pool.reserver());
        let mut detail = CounterCollector::new(LIMITS, pool.reserver());
        let b0 = toggle_scripted([3, 1], [5, 1], [1, 0], [[2, 1, 2], [1, 0, 0]]);
        let b1 = toggle_scripted([5, 2], [7, 2], [1, 0], [[3, 2, 2], [2, 0, 0]]);
        let d0 = toggle_scripted([0, 0], [0, 0], [0, 0], [[0, 0, 0], [0, 0, 0]]);
        let d1 = toggle_scripted([2, 0], [2, 0], [0, 0], [[2, 0, 0], [0, 0, 0]]);
        let read = |sample: &Scripted, gen_id| {
            acquire(sample, gen_id, &plan(), LIMITS, &pool.reserver()).unwrap()
        };
        assert_eq!(
            broad.observe(Ok(read(&b0, broad_gen))),
            CounterObservation::Initial
        );
        assert_eq!(
            broad.observe(Ok(read(&d0, detail_gen))),
            CounterObservation::GenerationChanged {
                previous: 7,
                current: 9
            },
            "a detail read never merges into a broad baseline"
        );
        assert_eq!(
            detail.observe(Ok(read(&d0, detail_gen))),
            CounterObservation::Initial
        );
        let CounterObservation::Advanced { deltas, .. } = detail.observe(Ok(read(&d1, detail_gen)))
        else {
            panic!("the detail stream telescopes on its own");
        };
        assert_eq!((deltas[0].entered, deltas[0].returned), (2, 2));
        // The broad stream, continued on its own generation elsewhere,
        // still telescopes exactly (proves the streams stay separate).
        let mut broad_alone = CounterCollector::new(LIMITS, pool.reserver());
        assert_eq!(
            broad_alone.observe(Ok(read(&b0, broad_gen))),
            CounterObservation::Initial
        );
        let CounterObservation::Advanced { deltas, .. } =
            broad_alone.observe(Ok(read(&b1, broad_gen)))
        else {
            panic!("the broad stream telescopes on its own");
        };
        assert_eq!((deltas[0].entered, deltas[0].returned), (2, 2));
    }

    #[test]
    fn growth_fd_floor_covers_retained_links_and_stage_charge() {
        assert_eq!(growth_fd_soft_floor(513), 5122);
        assert_eq!(growth_fd_soft_floor(8192), 20480);
        // The 8192-run peak: 15 prior stages retain 15360 links, the last
        // stage charges 512 * 2 + 1 + 1 = 1026 more, and session maps,
        // fixtures and pipes hold under 100.
        assert!(growth_fd_soft_floor(8192) > 15360 + 1026 + 100);
        // The 513-run first stage (1026) exceeds a small host's default
        // soft limit of 1024, which is why the cell raises it.
        assert!(growth_fd_soft_floor(513) > 1026);
    }

    #[test]
    fn growth_fd_budget_raises_soft_only_when_short() {
        use std::cell::Cell;
        // Soft already suffices: no setrlimit call.
        let calls = Cell::new(0);
        ensure_fd_budget_with(
            1026,
            || Ok((524288, 524288)),
            |_, _| {
                calls.set(calls.get() + 1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls.get(), 0);
        // Soft short, hard sufficient: raise soft only.
        let seen = Cell::new((0, 0));
        ensure_fd_budget_with(
            5122,
            || Ok((1024, 524288)),
            |soft, hard| {
                seen.set((soft, hard));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen.get(), (5122, 524288));
        // Hard short too: raise both (the privileged cell runs as root).
        let seen = Cell::new((0, 0));
        ensure_fd_budget_with(
            5122,
            || Ok((1024, 1024)),
            |soft, hard| {
                seen.set((soft, hard));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen.get(), (5122, 5122));
        // A failed raise surfaces; the cell turns it into a loud panic.
        let failed = ensure_fd_budget_with(
            5122,
            || Ok((1024, 1024)),
            |_, _| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
        );
        assert!(failed.is_err());
    }

    #[test]
    #[ignore = "requires prebuilt LP64 growth fixtures and a kernel that rejects the counter-bank object as too complex (E2BIG at load)"]
    fn counter_bank_session_verifier_complexity_refuses_clean_lp64() {
        use crate::attach::counter_banks::BankReservation;
        use std::path::PathBuf;
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
        assert_eq!(
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        );
        let provider = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER")
                .expect("prebuild counter-bank-growth.c with -DCOUNTER_BANK_GROWTH_PROVIDER"),
        );
        let workload = PathBuf::from(
            std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD")
                .expect("prebuild counter-bank-growth.c's LP64 dlopen/pthread driver"),
        );
        let fixture = GrowthDriver::spawn(&workload, &provider);
        let cpus = aya::util::nr_cpus().unwrap();
        let pool = SemanticResourcePool::reference_limit(2 * 1024 * 1024 * 1024);
        let base = BankReservation {
            retained_bytes: 128 * 1024 * 1024,
            transient_bytes: 64 * 1024 * 1024,
            metadata_bytes: 32 * 1024 * 1024,
            file_descriptors: cpus.checked_mul(4).unwrap() + 512,
        };
        // Embedded bytes, never staged OUT_DIR files: privileged cells
        // also run from a delivered binary (CI shards, Fedora live
        // hosts), where the build directory does not exist.
        let artifact = crate::attach::counter_banks::counter_object_for_mode(CounterMode::Counts);
        let scope = crate::attach::Scope::Pid(fixture.child.id());
        match Session::prepare_counter_banks(&scope, artifact, base, &pool.reserver()) {
            Ok(_) => panic!(
                "this refusal cell runs only where the kernel rejects the counter object with E2BIG; preparation succeeded"
            ),
            Err(error) => {
                let full = format!("{error:#}");
                if full.contains("helper 181") {
                    panic!(
                        "this cell needs a kernel with bpf_loop that still rejects the object; the old-kernel refusal cell owns pre-5.17 kernels: {full}"
                    );
                }
                let text = error.to_string();
                assert_eq!(
                    text,
                    "counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)",
                    "{full}"
                );
                assert!(text.len() < 512, "refusal must stay finite: {text}");
                assert!(
                    !text.contains("Processed") && !text.contains("insn"),
                    "no raw verifier log may survive: {text}"
                );
            }
        }
    }
}
