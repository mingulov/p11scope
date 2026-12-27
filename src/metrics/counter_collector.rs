//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Private preparation for independent cumulative counter collection.
//!
//! Acquisition supplies actual Session identity and complete native health.
//! Immutable row storage is shared, not deep-cloned under one charge. Each
//! returned delta batch retains its own allocation charge until its final drop.
//! Session collection generations must increase strictly on creation, using
//! checked nonzero allocation; an old Session can never be revived as new.

use super::counter_reader::ReaderShapeCause;
use super::{KernelControl, KernelEvidence};
use crate::plan::{AttachKey, Slot};
use crate::semantics_edge::resources::{ResourceLease, SemanticResourceReserver};
use p11scope_ebpf_common::{
    CountStats, CounterMode, LATENCY_BUCKETS, RvKey, SlotStats, TimestampStats,
};
use std::collections::BTreeMap;
use std::mem::align_of;
use std::num::NonZeroU64;
use std::ops::Deref;
use std::sync::Arc;

mod bounds;
use bounds::trees_bytes;
pub(super) use bounds::{CounterHealth, ReadReservation, ReadWindow, tree_bytes, vector_bytes};

/// Physical rows and distinct (slot, full-width RV) keys, per collector.
#[derive(Clone, Copy)]
pub(super) struct CounterLimits {
    pub(super) rows: usize,
    pub(super) rv_keys: usize,
}

/// Borrow existing wire cells only for the checked per-CPU fold. Retaining the
/// folded levels requires no boxed copy of the larger latency wire layout.
pub(super) enum CounterCell<'a> {
    Counts(&'a CountStats),
    Timestamps(&'a TimestampStats),
    Latency(&'a SlotStats),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CounterLevels {
    entered: u64,
    returned: u64,
    errors: u64,
    total_ns: u64,
    max_ns: u64,
    buckets: [u64; LATENCY_BUCKETS],
    rv_counts: BTreeMap<u64, u64>,
    internal: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CounterRow {
    slot: u32,
    target: AttachKey,
    mode: CounterMode,
    levels: CounterLevels,
}

pub(super) struct CounterRowView<'a> {
    pub(super) slot: u32,
    pub(super) target: AttachKey,
    pub(super) mode: CounterMode,
    pub(super) entered: u64,
    pub(super) returned: u64,
    pub(super) errors: u64,
    pub(super) total_ns: u64,
    pub(super) max_ns: u64,
    pub(super) buckets: &'a [u64; LATENCY_BUCKETS],
    pub(super) rv_counts: &'a BTreeMap<u64, u64>,
    pub(super) internal: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CounterField {
    Entered,
    Returned,
    Errors,
    TotalNs,
    MaxNs,
    Bucket(usize),
    Rv(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CounterIssue {
    Topology,
    Mode,
    GenerationRollback,
    Limits,
    ProducerSaturated,
    Contended,
    KernelEvidence,
    BankRouting,
    BankQuarantined,
    FoldOverflow(CounterField),
    Regressed { slot: u32, field: CounterField },
    Saturated { slot: u32, field: CounterField },
}

fn add(total: &mut u64, value: u64, field: CounterField) -> Result<(), CounterIssue> {
    *total = total
        .checked_add(value)
        .ok_or(CounterIssue::FoldOverflow(field))?;
    Ok(())
}

impl CounterRow {
    pub(super) fn view(&self) -> CounterRowView<'_> {
        CounterRowView {
            slot: self.slot,
            target: self.target,
            mode: self.mode,
            entered: self.levels.entered,
            returned: self.levels.returned,
            errors: self.levels.errors,
            total_ns: self.levels.total_ns,
            max_ns: self.levels.max_ns,
            buckets: &self.levels.buckets,
            rv_counts: &self.levels.rv_counts,
            internal: self.levels.internal,
        }
    }

    /// Bind a fold to the actual plan cell, independent of names/attribution.
    /// RV entries may repeat across CPUs; every fold and new key is checked.
    pub(super) fn fold<'a>(
        slot: &Slot,
        mode: CounterMode,
        cells: impl IntoIterator<Item = CounterCell<'a>>,
        rvs: impl IntoIterator<Item = (RvKey, u64)>,
        limits: CounterLimits,
        internal: u64,
    ) -> Result<Self, CounterIssue> {
        if limits.rows == 0 {
            return Err(CounterIssue::Limits);
        }
        let mut levels = CounterLevels::default();
        let mut any_cpu = false;
        for cell in cells {
            any_cpu = true;
            let (entered, returned, errors, total_ns, max_ns) = match (mode, cell) {
                (CounterMode::Counts, CounterCell::Counts(value)) => {
                    (value.entered, value.returned, value.errors, 0, 0)
                }
                (CounterMode::Timestamps, CounterCell::Timestamps(value)) => (
                    value.entered,
                    value.returned,
                    value.errors,
                    value.total_ns,
                    value.max_ns,
                ),
                (CounterMode::Latency, CounterCell::Latency(value)) => {
                    for (index, value) in value.buckets.into_iter().enumerate() {
                        add(
                            &mut levels.buckets[index],
                            value,
                            CounterField::Bucket(index),
                        )?;
                    }
                    (
                        value.entered,
                        value.returned,
                        value.errors,
                        value.total_ns,
                        value.max_ns,
                    )
                }
                _ => return Err(CounterIssue::Mode),
            };
            add(&mut levels.entered, entered, CounterField::Entered)?;
            add(&mut levels.returned, returned, CounterField::Returned)?;
            add(&mut levels.errors, errors, CounterField::Errors)?;
            add(&mut levels.total_ns, total_ns, CounterField::TotalNs)?;
            levels.max_ns = levels.max_ns.max(max_ns);
        }
        if !any_cpu {
            return Err(CounterIssue::Topology);
        }
        for (key, value) in rvs {
            if key.slot != slot.index || key._pad != 0 {
                return Err(CounterIssue::Topology);
            }
            if !levels.rv_counts.contains_key(&key.rv) && levels.rv_counts.len() >= limits.rv_keys {
                return Err(CounterIssue::Limits);
            }
            add(
                levels.rv_counts.entry(key.rv).or_default(),
                value,
                CounterField::Rv(key.rv),
            )?;
        }
        levels.internal = internal;
        Ok(Self {
            slot: slot.index,
            target: AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            },
            mode,
            levels,
        })
    }

    fn saturation(&self) -> Option<CounterField> {
        let levels = &self.levels;
        for (field, value) in [
            (CounterField::Entered, levels.entered),
            (CounterField::Returned, levels.returned),
            (CounterField::Errors, levels.errors),
            (CounterField::TotalNs, levels.total_ns),
        ] {
            if value == u64::MAX {
                return Some(field);
            }
        }
        for (index, &value) in levels.buckets.iter().enumerate() {
            if value == u64::MAX {
                return Some(CounterField::Bucket(index));
            }
        }
        levels
            .rv_counts
            .iter()
            .find_map(|(&rv, &value)| (value == u64::MAX).then_some(CounterField::Rv(rv)))
    }
}

#[derive(Debug)]
struct CounterRows {
    values: Vec<CounterRow>,
    _storage: ResourceLease,
}

impl Deref for CounterRows {
    type Target = [CounterRow];

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

const _: () = {
    assert!(align_of::<CounterRow>() <= 8);
    assert!(align_of::<CounterCellDelta>() <= 8);
    assert!(align_of::<CounterRows>() <= 8);
    assert!(align_of::<AttachKey>() <= 8);
};

/// Per-bank gaps from one counter acquisition: slots whose bank cell could
/// not be folded (their counts are unknown, not exact) and whether the
/// health or kernel evidence read failed (evidence degraded, not exact).
/// All zeros/false when the acquisition was exact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CounterGaps {
    pub failed_slots: u64,
    pub health_failed: bool,
    pub kernel_failed: bool,
}

impl CounterGaps {
    pub(super) fn is_clean(&self) -> bool {
        self.failed_slots == 0 && !self.health_failed && !self.kernel_failed
    }
}

#[derive(Debug, Clone)]
pub(super) struct CounterRead {
    generation: NonZeroU64,
    mode: CounterMode,
    window: Option<ReadWindow>,
    rows: Result<Arc<CounterRows>, CounterIssue>,
    health: CounterHealth,
    kernel: KernelEvidence,
    gaps: CounterGaps,
    rv_lower_bound: bool,
}

#[derive(Clone, Copy)]
pub(super) struct CounterReadView<'a> {
    pub(super) generation: NonZeroU64,
    pub(super) mode: CounterMode,
    pub(super) window: Option<ReadWindow>,
    pub(super) rows: Result<&'a [CounterRow], CounterIssue>,
    pub(super) health: CounterHealth,
    pub(super) kernel: KernelEvidence,
    pub(super) gaps: CounterGaps,
    pub(super) rv_lower_bound: bool,
}

impl CounterRead {
    pub(super) fn view(&self) -> CounterReadView<'_> {
        CounterReadView {
            generation: self.generation,
            mode: self.mode,
            window: self.window,
            rows: self
                .rows
                .as_deref()
                .map(|rows| &**rows)
                .map_err(|&issue| issue),
            health: self.health,
            kernel: self.kernel,
            gaps: self.gaps,
            rv_lower_bound: self.rv_lower_bound,
        }
    }

    /// Attach per-bank gaps to an acquisition that folded partial rows.
    /// Exact acquisitions keep the default clean gaps.
    pub(super) fn set_gaps(&mut self, gaps: CounterGaps) {
        self.gaps = gaps;
    }

    #[cfg(test)]
    pub(super) fn set_kernel_for_test(&mut self, kernel: KernelEvidence) {
        self.kernel = kernel;
    }

    /// Mark the RV table of this acquisition as a lower bound: at least one
    /// RV insert failed in the kernel, so per-RV counts undercount while
    /// endpoint counts stay exact. Set from `rv_exhausted`, never cleared.
    pub(super) fn set_rv_lower_bound(&mut self, exhausted: bool) {
        self.rv_lower_bound = exhausted;
    }

    /// A known-generation fold/limit failure is an explicit loss input. An
    /// incomplete map scrape instead supplies the outer ReadStage error.
    pub(super) fn new(
        generation: NonZeroU64,
        mode: CounterMode,
        window: Option<ReadWindow>,
        rows: Result<Vec<CounterRow>, CounterIssue>,
        health: CounterHealth,
        kernel: KernelEvidence,
        reservation: ReadReservation,
    ) -> Result<Self, ReadStage> {
        let rows = match rows {
            Ok(rows) => {
                let keys = rows.iter().try_fold(0usize, |count, row| {
                    count.checked_add(row.levels.rv_counts.len())
                });
                if rows.capacity() > reservation.rows
                    || keys.is_none_or(|keys| keys > reservation.rv_keys)
                {
                    return Err(ReadStage::Budget);
                }
                Ok(Arc::new(CounterRows {
                    values: rows,
                    _storage: reservation.storage,
                }))
            }
            Err(issue) => Err(issue),
        };
        Ok(Self {
            generation,
            mode,
            window,
            rows,
            health,
            kernel,
            gaps: CounterGaps::default(),
            rv_lower_bound: false,
        })
    }

    fn validate(&self, limits: CounterLimits) -> Result<(), CounterIssue> {
        let rows: &[CounterRow] = self.rows.as_deref().map_err(|&issue| issue)?;
        // Check storage before allocating differences or a replacement
        // baseline. RV limits count keys across all physical rows.
        if rows.len() > limits.rows {
            return Err(CounterIssue::Limits);
        }
        let mut keys = 0usize;
        for row in rows {
            keys = keys
                .checked_add(row.levels.rv_counts.len())
                .filter(|&keys| keys <= limits.rv_keys)
                .ok_or(CounterIssue::Limits)?;
        }
        if self.health.saturated {
            return Err(CounterIssue::ProducerSaturated);
        }
        if self.health.contended {
            return Err(CounterIssue::Contended);
        }
        // Kernel loss/control evidence never fails validation: a counted
        // loss rides the read (`CounterRead.kernel`) while its rows stay
        // exact for what the kernel counted, and render names the loss.
        // Only the selected-detail window compares these cells across an
        // interval, through `counter_loss_cells`.
        let mut previous = None;
        for row in rows {
            if row.mode != self.mode {
                return Err(CounterIssue::Mode);
            }
            if previous.is_some_and(|index| index >= row.slot) {
                return Err(CounterIssue::Topology);
            }
            previous = Some(row.slot);
            if let Some(field) = row.saturation() {
                return Err(CounterIssue::Saturated {
                    slot: row.slot,
                    field,
                });
            }
        }
        Ok(())
    }
}

/// Width of the selected-detail loss vector. It combines nine loss
/// counters, four owner/identity/root counters and nesting uncertainty.
/// The EVIDENCE map also has length-specific and suppression counters,
/// and the control counters live outside that map.
pub(super) const COUNTER_LOSS_CELLS: usize = 14;

/// Every kernel counter that says capture lost or missed something: the
/// ends of a window compare them, and clean evidence has them all zero.
/// Every field is named here, so a new counter does not compile until
/// somebody decides about it. `nest_untracked` makes an interval uncertain;
/// `nest_suppressed` records successful suppression and is harmless.
pub(super) fn counter_loss_cells(kernel: &KernelEvidence) -> [u64; COUNTER_LOSS_CELLS] {
    let KernelEvidence {
        ring_loss,
        start_insert_failures,
        unmatched_returns,
        rv_update_failures,
        cgroup_scope_failures,
        semantic_capture_failures,
        template_tail_failures,
        unregistered_mechanisms,
        abi_refusals,
        nest_suppressed: _,
        nest_untracked,
        control,
        // Which cells were not read, not a count.
        unknown_cells: _,
    } = *kernel;
    let KernelControl {
        owner_poison,
        owner_admission_failures,
        identity_unavailable,
        // The refusals it causes are counted in `identity_unavailable`.
        identity_budget_exhausted: _,
        root_failures,
    } = control;
    [
        ring_loss,
        start_insert_failures,
        unmatched_returns,
        rv_update_failures,
        cgroup_scope_failures,
        semantic_capture_failures,
        template_tail_failures,
        unregistered_mechanisms,
        abi_refusals,
        owner_poison,
        owner_admission_failures,
        identity_unavailable,
        root_failures,
        nest_untracked,
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadStage {
    Shape(ReaderShapeCause),
    Budget,
    Stats,
    Rvs,
    Health,
    KernelEvidence,
    BankRouting,
    BankQuarantined,
}

enum CollectionFailure {
    Issue(CounterIssue),
    Budget,
}

impl From<CounterIssue> for CollectionFailure {
    fn from(issue: CounterIssue) -> Self {
        Self::Issue(issue)
    }
}

/// Component-wise sampled differences. Timing/buckets are available according
/// to mode; max_ns is the current cumulative maximum, never an interval max.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CounterCellDelta {
    pub(super) slot: u32,
    pub(super) target: AttachKey,
    pub(super) mode: CounterMode,
    pub(super) entered: u64,
    pub(super) returned: u64,
    pub(super) errors: u64,
    pub(super) total_ns: u64,
    pub(super) max_ns: u64,
    pub(super) buckets: [u64; LATENCY_BUCKETS],
    pub(super) rv_counts: BTreeMap<u64, u64>,
}

/// Moving the batch preserves its charge; indexing borrows cells without
/// producing a second, uncharged Vec/tree copy.
#[derive(Debug)]
pub(super) struct CounterDeltas {
    values: Vec<CounterCellDelta>,
    _storage: ResourceLease,
}

impl Deref for CounterDeltas {
    type Target = [CounterCellDelta];

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl PartialEq for CounterDeltas {
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values
    }
}

impl Eq for CounterDeltas {}

impl CounterDeltas {
    /// Keep only one slot's cells for selected-detail rendering. The
    /// batch keeps its original charge (conservative: the dropped
    /// cells stay paid for); no second allocation is charged.
    pub(super) fn retain_slot(&mut self, slot: u32) {
        self.values.retain(|delta| delta.slot == slot);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CounterObservation {
    Initial,
    Advanced {
        deltas: CounterDeltas,
        before: Option<ReadWindow>,
        after: Option<ReadWindow>,
    },
    GenerationChanged {
        previous: u64,
        current: u64,
    },
    ReadFailed(ReadStage),
    Unavailable(CounterIssue),
}

pub(super) struct CounterCollector {
    limits: CounterLimits,
    reserve: SemanticResourceReserver,
    generation: Option<NonZeroU64>,
    baseline: Option<CounterRead>,
    issue: Option<CounterIssue>,
}

impl CounterCollector {
    pub(super) fn current(&self) -> Option<&CounterRead> {
        self.baseline.as_ref()
    }

    pub(super) fn reserver(&self) -> &SemanticResourceReserver {
        &self.reserve
    }

    pub(super) fn new(limits: CounterLimits, reserve: SemanticResourceReserver) -> Self {
        Self {
            limits,
            reserve,
            generation: None,
            baseline: None,
            issue: None,
        }
    }

    pub(super) fn observe(&mut self, source: Result<CounterRead, ReadStage>) -> CounterObservation {
        let read = match source {
            Ok(read) => read,
            Err(stage) => return CounterObservation::ReadFailed(stage),
        };
        let previous = self.generation;
        if previous.is_some_and(|generation| read.generation < generation) {
            // A stale read changes neither the current baseline nor its sticky
            // issue. The generation high water makes recovery history bounded.
            return CounterObservation::Unavailable(CounterIssue::GenerationRollback);
        }
        let same_generation = previous == Some(read.generation);
        if same_generation && let Some(issue) = self.issue {
            return CounterObservation::Unavailable(issue);
        }
        if let Err(issue) = read.validate(self.limits) {
            return self.latch(read.generation, issue);
        }
        if same_generation && !read.view().gaps.is_clean() {
            // Per-bank gaps with an existing baseline preserve the complete
            // baseline and report stale with named counts; only a first read
            // (no baseline) installs a partial baseline with gaps. Gaps are
            // transient (no sticky latch) so a later exact read can still
            // telescope from the preserved baseline.
            let gaps = read.view().gaps;
            let issue = if gaps.failed_slots > 0 {
                CounterIssue::Topology
            } else {
                CounterIssue::KernelEvidence
            };
            return CounterObservation::Unavailable(issue);
        }
        let observation = if same_generation {
            // A successful first read installs a baseline. An unsuccessful
            // first read latches an issue above and cannot reach this arm.
            let old = self
                .baseline
                .as_ref()
                .expect("healthy generation has a baseline");
            match differences(old, &read, &self.reserve) {
                Ok(deltas) => CounterObservation::Advanced {
                    deltas,
                    before: old.window,
                    after: read.window,
                },
                Err(CollectionFailure::Issue(issue)) => return self.latch(read.generation, issue),
                Err(CollectionFailure::Budget) => {
                    return CounterObservation::ReadFailed(ReadStage::Budget);
                }
            }
        } else if let Some(previous) = previous {
            CounterObservation::GenerationChanged {
                previous: previous.get(),
                current: read.generation.get(),
            }
        } else {
            CounterObservation::Initial
        };
        // The only baseline write follows every complete validation/fold.
        self.generation = Some(read.generation);
        self.baseline = Some(read);
        self.issue = None;
        observation
    }

    fn latch(&mut self, generation: NonZeroU64, issue: CounterIssue) -> CounterObservation {
        self.generation = Some(generation);
        self.issue = Some(issue);
        CounterObservation::Unavailable(issue)
    }
}

fn differences(
    old: &CounterRead,
    current: &CounterRead,
    reserve: &SemanticResourceReserver,
) -> Result<CounterDeltas, CollectionFailure> {
    if old.mode != current.mode {
        return Err(CounterIssue::Mode.into());
    }
    let old_rows = old
        .rows
        .as_deref()
        .map_err(|&issue| CollectionFailure::Issue(issue))?;
    let rows = current
        .rows
        .as_deref()
        .map_err(|&issue| CollectionFailure::Issue(issue))?;
    if rows.len() < old_rows.len() {
        return Err(CounterIssue::Topology.into());
    }
    let keys = rows
        .iter()
        .try_fold(0usize, |count, row| {
            count.checked_add(row.levels.rv_counts.len())
        })
        .ok_or(CollectionFailure::Budget)?;
    let bytes = vector_bytes::<CounterCellDelta>(rows.len())
        .and_then(|bytes| bytes.checked_add(trees_bytes::<u64, u64>(rows.len(), keys)?))
        .ok_or(CollectionFailure::Budget)?;
    let storage = reserve
        .reserve(bytes)
        .map_err(|_| CollectionFailure::Budget)?;
    let mut deltas = Vec::with_capacity(rows.len());
    let zero = CounterLevels::default();
    for (index, row) in rows.iter().enumerate() {
        let before = if let Some(old) = old_rows.get(index) {
            if (old.slot, old.target) != (row.slot, row.target)
                || old
                    .levels
                    .rv_counts
                    .iter()
                    .any(|(rv, &count)| count > 0 && !row.levels.rv_counts.contains_key(rv))
            {
                return Err(CounterIssue::Topology.into());
            }
            &old.levels
        } else {
            &zero
        };
        let after = &row.levels;
        let subtract = |now: u64, then: u64, field| {
            now.checked_sub(then).ok_or(CounterIssue::Regressed {
                slot: row.slot,
                field,
            })
        };
        let mut delta = CounterCellDelta {
            slot: row.slot,
            target: row.target,
            mode: row.mode,
            entered: subtract(after.entered, before.entered, CounterField::Entered)?,
            returned: subtract(after.returned, before.returned, CounterField::Returned)?,
            errors: subtract(after.errors, before.errors, CounterField::Errors)?,
            total_ns: subtract(after.total_ns, before.total_ns, CounterField::TotalNs)?,
            max_ns: after.max_ns,
            buckets: [0; LATENCY_BUCKETS],
            rv_counts: BTreeMap::new(),
        };
        subtract(after.max_ns, before.max_ns, CounterField::MaxNs)?;
        for (index, value) in delta.buckets.iter_mut().enumerate() {
            *value = subtract(
                after.buckets[index],
                before.buckets[index],
                CounterField::Bucket(index),
            )?;
        }
        for (&rv, &now) in &after.rv_counts {
            let count = subtract(
                now,
                before.rv_counts.get(&rv).copied().unwrap_or(0),
                CounterField::Rv(rv),
            )?;
            if count != 0 {
                delta.rv_counts.insert(rv, count);
            }
        }
        deltas.push(delta);
    }
    Ok(CounterDeltas {
        values: deltas,
        _storage: storage,
    })
}

#[cfg(test)]
mod tests;
