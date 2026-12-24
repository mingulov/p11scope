//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private native counter acquisition; no public selector or reader activation.

use super::counter_collector::{
    CounterCell, CounterField, CounterGaps, CounterHealth, CounterIssue, CounterLimits,
    CounterRead, CounterRow, ReadReservation, ReadStage, ReadWindow,
};
use super::{KernelControl, KernelEvidence, derive_nest_untracked, saturating_total};
use crate::attach::Session;
use crate::bpf_maps::{ReadMap, Shape, Variant, map_key};
use crate::plan::{AttachPlan, Slot};
use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, SemanticResourceReserver};
use aya::maps::{Array, MapData, MapType, PerCpuArray, PerCpuHashMap};
use p11scope_ebpf_common::{
    CallStart, CountStats, CounterMode, EVIDENCE_ABI_REFUSALS, EVIDENCE_CELLS,
    EVIDENCE_CGROUP_SCOPE_FAILURES, EVIDENCE_NEST_SUPPRESSED, EVIDENCE_NEST_UNTRACKED,
    EVIDENCE_RING_LOSS, EVIDENCE_RV_UPDATE_FAILURES, EVIDENCE_SEMANTIC_CAPTURE_FAILURES,
    EVIDENCE_START_INSERT_FAILURES, EVIDENCE_TEMPLATE_TAIL_FAILURES, EVIDENCE_UNMATCHED_RETURNS,
    EVIDENCE_UNREGISTERED_MECHANISMS, IMAGE_IDENTITY_TICKET_LIMIT, ImageIdentityControl,
    RootAffiliationControl, RvKey, SlotStats, StartKey, ThreadOwnerControl, TimestampStats,
};
use std::mem::size_of;
use std::num::NonZeroU64;

#[cfg(test)]
mod nest_evidence_tests;
mod shape_cause;
pub(super) use shape_cause::ReaderShapeCause;

// These are the actual unselected artifact bounds, independent of the 8192
// planning ceiling or any Detailed SMALL/WIDE configuration.
const NATIVE_SLOTS: usize = 512;
const NATIVE_RVS: usize = 4096;
const NATIVE_STARTS: u32 = 16384;
// Bank objects compile the whole bank slot universe for per-slot maps
// the reader indexes directly (INTERNAL rides the slot, not a cell).
const BANKED_SLOTS: u32 = 8192;

/// The maps this reader names, each through its owner; it reads them only.
fn counter_map<'a>(ebpf: &'a crate::bpf_maps::Ebpf, name: &str) -> Option<ReadMap<'a>> {
    use crate::bpf_maps::{call_starts, counters, identity_controls};
    let own = match name {
        counters::slot_stats::LABEL => return counters::slot_stats::map(ebpf),
        counters::evidence::LABEL => return counters::evidence::map(ebpf),
        call_starts::start::LABEL => return call_starts::start::map(ebpf),
        identity_controls::thread_owner::LABEL => {
            return identity_controls::thread_owner::map(ebpf);
        }
        identity_controls::cookie::LABEL => return identity_controls::cookie::map(ebpf),
        identity_controls::root::LABEL => return identity_controls::root::map(ebpf),
        "RV_COUNTS" => map_key!("RV_COUNTS"),
        "COUNTER_HEALTH" => map_key!("COUNTER_HEALTH"),
        "INTERNAL" => map_key!("INTERNAL"),
        _ => return None,
    };
    ebpf.map(own).map(ReadMap::from)
}

/// Real Session identity only; legacy sessions refuse (no counter shape).
#[allow(dead_code)] // Staged Session bridge; no counter loader/selector is active.
pub(super) fn read(
    session: &Session,
    plan: &AttachPlan,
    mode: CounterMode,
    limits: CounterLimits,
    reserve: &SemanticResourceReserver,
) -> Result<CounterRead, ReadStage> {
    let source = NativeSource::new(
        |name| counter_map(&session.ebpf, name),
        mode,
        session.slot_object_failures(),
    )?;
    acquire(
        &source,
        session.counter_collection_generation(),
        plan,
        limits,
        reserve,
    )
}

/// Private bank bridge for every prepared counter mode (shared handles).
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

/// Acquires fresh rows from the exact prepared native owner.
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
        |name| counter_map(&session.ebpf, name),
        binding.mode(),
        CounterMode::Counts,
        binding.rv_keys(),
        binding.start_rows(),
        BANKED_SLOTS,
        Some(binding.possible_cpus()),
        session.slot_object_failures(),
    )?;
    let fault = session
        .ebpf
        .map(map_key!("COUNTER_BANK_FAULT"))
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
            CounterRow::fold(slot, mode, [CounterCell::Counts(&zero)], rvs, limits, 0)
        }
        CounterMode::Timestamps => {
            let zero = TimestampStats::default();
            CounterRow::fold(slot, mode, [CounterCell::Timestamps(&zero)], rvs, limits, 0)
        }
        CounterMode::Latency => {
            let zero = SlotStats::ZERO;
            CounterRow::fold(slot, mode, [CounterCell::Latency(&zero)], rvs, limits, 0)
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
            KernelEvidence::unknown()
        }
    };
    let rows = source.routing()?.map_or(rows, Err);
    // The bank writes the sticky RV fault bit before bumping the shared
    // evidence cell, but those are separate map writes; userspace samples
    // the cell in kernel() above and the bit here. A bit-only sample is
    // therefore a possible write-window read, never clean evidence: the
    // bit alone must close the RV table as unproven. The pairing is a
    // logical/quiescent invariant, not an atomic snapshot.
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
    internal: PerCpuArray<&'a MapData, u64>,
    owner: Array<&'a MapData, ThreadOwnerControl>,
    cookie: Array<&'a MapData, ImageIdentityControl>,
    root: Array<&'a MapData, RootAffiliationControl>,
    /// Session-retained publication failures, derived at read time.
    publication_failures: u64,
}

struct BankedSource<'a> {
    native: NativeSource<'a>,
    view: &'a crate::attach::counter_banks::CounterBankView,
    ebpf: &'a crate::bpf_maps::Ebpf,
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
        // Sticky fault map, sampled independently of health/evidence.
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
        let internal = self.native.internal_total(slot)?;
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
                    internal,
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
                    internal,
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
                    internal,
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

fn shape<'a>(
    map: impl Into<Shape<'a>>,
    kind: MapType,
    key: usize,
    value: usize,
    capacity: u32,
    cause: ReaderShapeCause,
) -> Result<(), ReadStage> {
    let map = map.into();
    if !matches!(
        map.variant(),
        Variant::PerCpuArray | Variant::PerCpuHashMap | Variant::Array | Variant::HashMap
    ) {
        return Err(ReadStage::Shape(cause));
    }
    let found = map
        .metadata("counter")
        .map_err(|_| ReadStage::Shape(cause))?;
    if found.map_type != kind
        || found.key_size as usize != key
        || found.value_size as usize != value
        || found.max_entries != capacity
        || found.flags != 0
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
    fn new(
        lookup: impl Fn(&str) -> Option<ReadMap<'a>>,
        mode: CounterMode,
        publication_failures: u64,
    ) -> Result<Self, ReadStage> {
        // Fixed native artifacts carry a per-mode STATS template.
        Self::with_bounds(
            lookup,
            mode,
            mode,
            NATIVE_RVS,
            NATIVE_STARTS,
            NATIVE_SLOTS as u32,
            None,
            publication_failures,
        )
    }

    #[allow(clippy::too_many_arguments)] // The fixed artifact bounds plus the retained failures, one checked constructor.
    fn with_bounds(
        lookup: impl Fn(&str) -> Option<ReadMap<'a>>,
        mode: CounterMode,
        stats_shape: CounterMode,
        rv_keys: usize,
        start_rows: u32,
        internal_slots: u32,
        expected_cpus: Option<usize>,
        publication_failures: u64,
    ) -> Result<Self, ReadStage> {
        let stats = lookup(crate::bpf_maps::counters::slot_stats::LABEL)
            .ok_or(ReadStage::Shape(ReaderShapeCause::StatsMapMissing))?;
        let rvs = lookup("RV_COUNTS").ok_or(ReadStage::Shape(ReaderShapeCause::RvMapMissing))?;
        let starts = lookup(crate::bpf_maps::call_starts::start::LABEL)
            .ok_or(ReadStage::Shape(ReaderShapeCause::StartsMapMissing))?;
        let health =
            lookup("COUNTER_HEALTH").ok_or(ReadStage::Shape(ReaderShapeCause::HealthMapMissing))?;
        let evidence = lookup(crate::bpf_maps::counters::evidence::LABEL)
            .ok_or(ReadStage::Shape(ReaderShapeCause::EvidenceMapMissing))?;
        let internal =
            lookup("INTERNAL").ok_or(ReadStage::Shape(ReaderShapeCause::InternalMapMissing))?;
        let owner = lookup(crate::bpf_maps::identity_controls::thread_owner::LABEL)
            .ok_or(ReadStage::Shape(ReaderShapeCause::OwnerMapMissing))?;
        let cookie = lookup(crate::bpf_maps::identity_controls::cookie::LABEL)
            .ok_or(ReadStage::Shape(ReaderShapeCause::CookieMapMissing))?;
        let root = lookup(crate::bpf_maps::identity_controls::root::LABEL)
            .ok_or(ReadStage::Shape(ReaderShapeCause::RootMapMissing))?;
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
            internal,
            MapType::PerCpuArray,
            4,
            8,
            internal_slots,
            ReaderShapeCause::InternalShape,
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
            internal: PerCpuArray::try_from(internal)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::InternalView))?,
            owner: Array::try_from(owner)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::OwnerView))?,
            cookie: Array::try_from(cookie)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::CookieView))?,
            root: Array::try_from(root)
                .map_err(|_| ReadStage::Shape(ReaderShapeCause::RootView))?,
            publication_failures,
        })
    }

    fn cpu_count(&self, count: usize, stage: ReadStage) -> Result<(), ReadStage> {
        if count == self.cpus {
            Ok(())
        } else {
            Err(stage)
        }
    }

    /// One slot's suppressed-firing total across CPUs (saturating).
    fn internal_total(&self, slot: &Slot) -> Result<u64, ReadStage> {
        let values = self
            .internal
            .get(&slot.index, 0)
            .map_err(|_| ReadStage::Stats)?;
        self.cpu_count(values.len(), ReadStage::Stats)?;
        Ok(saturating_total(values.iter().copied()))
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
        let internal = self.internal_total(slot)?;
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
                    internal,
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
                    internal,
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
                    internal,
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
            nest_suppressed: read(EVIDENCE_NEST_SUPPRESSED)?,
            nest_untracked: derive_nest_untracked(
                read(EVIDENCE_NEST_UNTRACKED)?,
                self.publication_failures,
            ),
            control: KernelControl::from_cells(Some(owner), Some(cookie), Some(root)),
            unknown_cells: 0,
        })
    }
    fn now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "counter_reader/tests/cli_report_fixture.rs"]
mod cli_report_fixture;
