//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Reading the aggregate maps. PerCpu values are summed in userspace;
//! percentiles come from log2 buckets and are therefore approximations
//! (the lower bound of the containing bucket), which every renderer must
//! state.

mod kernel_control;
use crate::bpf_maps::map_key;
pub use kernel_control::{
    ImageTransitions, KernelControl, KernelControlEvidence, LoaderTransitions, kernel_control,
};
#[cfg(test)]
use kernel_control::{OWNER_POISON_NAMES, identity_notice_line};
use kernel_control::{notice_kernel_control, root_cell};

// Staged private collector; Session acquisition and admission charging follow
// separately. Existing readers and their public report layout stay unchanged.
mod counter_collector;

// Private, unselected native reader; runtime admission/activation is separate.
mod counter_reader;

mod counter_projection;

pub(crate) mod selected_detail;
pub(crate) mod selected_detail_driver;
// K0 live cells (this lane): `--select-endpoint` detail on a real
// SoftHSM workload, run by the controller on Fedora as root.
#[cfg(test)]
mod k0_live_cells;

#[cfg(test)]
mod nest_evidence_tests;

pub(crate) use counter_projection::{
    CaptureCollection, CaptureSnapshot, CounterCaptureInputs, PrearmRead,
};

#[cfg(test)]
pub(crate) use counter_projection::tests::{
    ConsumerFault, ConsumerFixture, prearm_read::PrearmFault,
};

use crate::attach::Session;
use crate::bpf_maps::counters::{cell_total, saturating_total};
use crate::plan::{AttachPlan, ModuleId};
use anyhow::{Context as _, Result};
use aya::maps::{PerCpuArray, PerCpuHashMap};
use p11scope_ebpf_common::{
    CounterMode, EVIDENCE_ABI_REFUSALS, EVIDENCE_CGROUP_SCOPE_FAILURES, EVIDENCE_NEST_SUPPRESSED,
    EVIDENCE_NEST_UNTRACKED, EVIDENCE_RING_LOSS, EVIDENCE_RV_UPDATE_FAILURES,
    EVIDENCE_SEMANTIC_CAPTURE_FAILURES, EVIDENCE_START_INSERT_FAILURES,
    EVIDENCE_TEMPLATE_TAIL_FAILURES, EVIDENCE_UNMATCHED_RETURNS, EVIDENCE_UNREGISTERED_MECHANISMS,
    ImageIdentityControl, LATENCY_BUCKETS, RootAffiliationControl, RvKey, SlotStats,
    ThreadOwnerControl,
};
#[cfg(test)]
use p11scope_ebpf_common::{
    IMAGE_IDENTITY_TICKET_LIMIT, ImageBankSelect, LoaderGateControl, OWNER_BAD_CONTROL,
    OWNER_BAD_RECORD, OWNER_BOOKKEEPING_FAILED, OWNER_CLASSIFIER_FAILED, OWNER_DELETE_FAILED,
    OWNER_DIRECTORY_MISMATCH, OWNER_LOOKUP_UNKNOWN, OWNER_REFUND_FAILED,
    OWNER_START_COUNT_MISMATCH, OWNER_START_KEY_MISMATCH, OWNER_START_ROW_MISSING,
    OWNER_STATE_DELETE_FAILED, ROOT_BAD_CELL, ROOT_CAPACITY, ROOT_RESERVE_CAS,
};
use std::collections::BTreeMap;

/// What the probes of a row did with the arguments of the calls. The later
/// one says more, and wins when two rows of one function are added up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArgumentReads {
    /// The calls were only counted.
    Never,
    Always,
    /// Read until the proof of the function table was taken back, then only
    /// counted.
    AtFirst,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SlotReport {
    pub names: Vec<String>,
    pub aliased: bool,
    pub semantic_authorized: bool,
    /// Whether the probe read the arguments of the calls, which mechanisms
    /// and sessions come from. `semantic_authorized` does not say so: it can
    /// turn true after the probe was attached for counting.
    pub argument_reads: ArgumentReads,
    /// The module these counts belong to; `None` when two modules publish this
    /// target and neither can be credited (spec §4.7).
    pub module: Option<ModuleId>,
    /// True exactly when `module` is `None` because the slot was ever shared.
    pub module_ambiguous: bool,
    /// True exactly when `module` is `None` for the other reason: a real
    /// allocated aggregate cell with no accepted sole owner (for example an
    /// endpoint whose post-mutation generation validation failed). Exclusive
    /// with `module_ambiguous` by construction.
    pub module_unresolved: bool,
    /// Timing capability of the native counter cell used for this row,
    /// independent of semantic authorization or requested CLI options.
    pub mode: CounterMode,
    /// Completed calls (entry and return both observed).
    pub calls: u64,
    pub errors: u64,
    /// Entered but never returned by capture end — excluded from latency.
    pub in_flight: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub buckets: [u64; LATENCY_BUCKETS],
    /// CK_RV → count.
    pub rv_counts: BTreeMap<u64, u64>,
    /// The slot's exact target offset inside its pinned object.
    pub file_offset: u64,
    /// The pinned object that offset is in, when the plan recorded it.
    pub target_object: Option<crate::plan::TargetObject>,
    /// Every table ordinal that reached the target (`plan::SlotOrdinal`).
    pub ordinals: Vec<crate::plan::SlotOrdinal>,
    /// Why the row's names stayed unknown, as stable schema tokens,
    /// sorted. Nonempty exactly when `names` is `["unknown"]`.
    pub unnamed_reasons: Vec<String>,
    /// Suppressed same-provider firings at this slot (nested internal
    /// calls and tail-jump continuations). Rendered only with
    /// `--count-internal-calls`; never added into `calls`.
    pub internal_calls: u64,
}

impl SlotReport {
    /// Something was counted here and no provider file is proven for it. A
    /// cell that saw no call withholds nothing from the reader.
    pub(crate) fn counted_without_provider(&self) -> bool {
        self.module_unresolved && (self.calls > 0 || self.in_flight > 0 || self.internal_calls > 0)
    }
}

/// The rows without a proven provider file that counted anything; `None`
/// when that is every such row.
pub(crate) fn counted_without_provider(reports: &[SlotReport]) -> Option<usize> {
    let unresolved = reports.iter().filter(|report| report.module_unresolved);
    let counted = unresolved
        .clone()
        .filter(|report| report.counted_without_provider())
        .count();
    (counted < unresolved.count()).then_some(counted)
}

pub(crate) fn slot_report(
    plan: &AttachPlan,
    slot: &crate::plan::Slot,
    acc: SlotStats,
    rv_counts: BTreeMap<u64, u64>,
    internal_calls: u64,
) -> SlotReport {
    let module = plan.module_of_slot(slot.index);
    let module_ambiguous = plan.slot_is_module_ambiguous(slot.index);
    SlotReport {
        names: slot.names.clone(),
        aliased: slot.aliased,
        semantic_authorized: slot.semantic_authorized,
        argument_reads: plan.argument_reads(slot),
        module,
        module_ambiguous,
        // The exclusive third case, derived from the other two rather than
        // from a second owner list that could drift out of step with them.
        module_unresolved: module.is_none() && !module_ambiguous,
        // This constructor consumes the actual legacy SlotStats layout.
        mode: CounterMode::Latency,
        calls: acc.returned,
        errors: acc.errors,
        in_flight: acc.entered.saturating_sub(acc.returned),
        total_ns: acc.total_ns,
        max_ns: acc.max_ns,
        buckets: acc.buckets,
        rv_counts,
        file_offset: slot.file_offset,
        target_object: plan.target_object_of(slot),
        ordinals: plan.ordinals_of(slot),
        unnamed_reasons: plan
            .unnamed_reasons_of(slot)
            .into_iter()
            .map(str::to_string)
            .collect(),
        internal_calls,
    }
}

/// Gaps from a legacy aggregate read: slots whose STATS cell could not be
/// read (zero counts are unknown, not exact), whether the RV table read
/// failed (per-slot RV breakdowns may be incomplete), and slots whose
/// INTERNAL cell could not be read (per-slot `internal_calls` zero as
/// unknown, never as exact). `internal_absent` names a missing INTERNAL
/// map: exact zero only while the kernel `nest_suppressed` cell is
/// also zero (promoted to `unread_internal` by
/// [`LegacyReadGaps::note_internal_absence`] when it is not).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LegacySlotGaps {
    pub unread_stats: u64,
    pub rv_failed: bool,
    pub unread_internal: u64,
    pub internal_absent: bool,
}

/// Unknown kernel-evidence cells: one bit per EVIDENCE index and control
/// cell. A set bit means that cell read 0 as unknown, not exact.
pub(crate) const LEGACY_UNKNOWN_RING_LOSS: u64 = 1 << 0;
pub(crate) const LEGACY_UNKNOWN_START_INSERT: u64 = 1 << 1;
pub(crate) const LEGACY_UNKNOWN_UNMATCHED_RETURNS: u64 = 1 << 2;
pub(crate) const LEGACY_UNKNOWN_RV_UPDATES: u64 = 1 << 3;
pub(crate) const LEGACY_UNKNOWN_CGROUP_SCOPE: u64 = 1 << 4;
pub(crate) const LEGACY_UNKNOWN_SEMANTIC_CAPTURE: u64 = 1 << 5;
pub(crate) const LEGACY_UNKNOWN_TEMPLATE_TAIL: u64 = 1 << 6;
pub(crate) const LEGACY_UNKNOWN_UNREGISTERED_MECHANISMS: u64 = 1 << 7;
pub(crate) const LEGACY_UNKNOWN_ABI_REFUSALS: u64 = 1 << 8;
pub(crate) const LEGACY_UNKNOWN_OWNER: u64 = 1 << 9;
pub(crate) const LEGACY_UNKNOWN_COOKIE: u64 = 1 << 10;
pub(crate) const LEGACY_UNKNOWN_ROOT: u64 = 1 << 11;
pub(crate) const LEGACY_UNKNOWN_NEST_SUPPRESSED: u64 = 1 << 12;
pub(crate) const LEGACY_UNKNOWN_NEST_UNTRACKED: u64 = 1 << 13;

/// Every unknown bit set: a kernel-evidence read that never landed.
pub(crate) const LEGACY_UNKNOWN_ALL: u64 = (1 << LEGACY_UNKNOWN_CELLS.len()) - 1;

/// Where the number of an EVIDENCE cell goes.
type EvidenceField = fn(&mut KernelEvidence) -> &mut u64;

/// A cell of the kernel evidence: its name, the bit that marks it unread and,
/// for an EVIDENCE cell, its index and its field.
type LegacyCell = (&'static str, u64, Option<(u32, EvidenceField)>);

/// Every cell of the kernel evidence, in bit order. The control cells are read
/// by [`compose_legacy_controls`].
pub(crate) const LEGACY_UNKNOWN_CELLS: &[LegacyCell] = &[
    (
        "ring_loss",
        LEGACY_UNKNOWN_RING_LOSS,
        Some((EVIDENCE_RING_LOSS, |e| &mut e.ring_loss)),
    ),
    (
        "start_insert_failures",
        LEGACY_UNKNOWN_START_INSERT,
        Some((EVIDENCE_START_INSERT_FAILURES, |e| {
            &mut e.start_insert_failures
        })),
    ),
    (
        "unmatched_returns",
        LEGACY_UNKNOWN_UNMATCHED_RETURNS,
        Some((EVIDENCE_UNMATCHED_RETURNS, |e| &mut e.unmatched_returns)),
    ),
    (
        "rv_update_failures",
        LEGACY_UNKNOWN_RV_UPDATES,
        Some((EVIDENCE_RV_UPDATE_FAILURES, |e| &mut e.rv_update_failures)),
    ),
    (
        "cgroup_scope_failures",
        LEGACY_UNKNOWN_CGROUP_SCOPE,
        Some((EVIDENCE_CGROUP_SCOPE_FAILURES, |e| {
            &mut e.cgroup_scope_failures
        })),
    ),
    (
        "semantic_capture_failures",
        LEGACY_UNKNOWN_SEMANTIC_CAPTURE,
        Some((EVIDENCE_SEMANTIC_CAPTURE_FAILURES, |e| {
            &mut e.semantic_capture_failures
        })),
    ),
    (
        "template_tail_failures",
        LEGACY_UNKNOWN_TEMPLATE_TAIL,
        Some((EVIDENCE_TEMPLATE_TAIL_FAILURES, |e| {
            &mut e.template_tail_failures
        })),
    ),
    (
        "unregistered_mechanisms",
        LEGACY_UNKNOWN_UNREGISTERED_MECHANISMS,
        Some((EVIDENCE_UNREGISTERED_MECHANISMS, |e| {
            &mut e.unregistered_mechanisms
        })),
    ),
    (
        "abi_refusals",
        LEGACY_UNKNOWN_ABI_REFUSALS,
        Some((EVIDENCE_ABI_REFUSALS, |e| &mut e.abi_refusals)),
    ),
    ("owner", LEGACY_UNKNOWN_OWNER, None),
    ("cookie", LEGACY_UNKNOWN_COOKIE, None),
    ("root", LEGACY_UNKNOWN_ROOT, None),
    (
        "nest_suppressed",
        LEGACY_UNKNOWN_NEST_SUPPRESSED,
        Some((EVIDENCE_NEST_SUPPRESSED, |e| &mut e.nest_suppressed)),
    ),
    (
        "nest_untracked",
        LEGACY_UNKNOWN_NEST_UNTRACKED,
        Some((EVIDENCE_NEST_UNTRACKED, |e| &mut e.nest_untracked)),
    ),
];

fn collect_legacy_rvs(
    entries: Vec<Result<(RvKey, u64), ()>>,
) -> (BTreeMap<u32, BTreeMap<u64, u64>>, bool) {
    let mut map: BTreeMap<u32, BTreeMap<u64, u64>> = BTreeMap::new();
    let mut rv_failed = false;
    for entry in entries {
        match entry {
            Ok((key, total)) => {
                if total > 0 {
                    let slot_rv = map.entry(key.slot).or_default().entry(key.rv).or_default();
                    *slot_rv = slot_rv.saturating_add(total);
                }
            }
            Err(()) => {
                rv_failed = true;
            }
        }
    }
    (map, rv_failed)
}

fn collect_legacy_reports(
    plan: &AttachPlan,
    get_stats: impl Fn(u32) -> Result<Vec<SlotStats>, ()>,
    rvs: Vec<(RvKey, u64)>,
    get_internal: impl Fn(u32) -> Result<u64, ()>,
) -> (Vec<SlotReport>, LegacySlotGaps) {
    let mut rv_by_slot: BTreeMap<u32, BTreeMap<u64, u64>> = BTreeMap::new();
    for (key, total) in rvs {
        if total > 0 {
            let slot_rv = rv_by_slot
                .entry(key.slot)
                .or_default()
                .entry(key.rv)
                .or_default();
            *slot_rv = slot_rv.saturating_add(total);
        }
    }
    let mut out = Vec::with_capacity(plan.slots.len());
    let mut unread_stats = 0u64;
    let mut unread_internal = 0u64;
    for slot in &plan.slots {
        let internal_calls = match get_internal(slot.index) {
            Ok(value) => value,
            Err(()) => {
                unread_internal = unread_internal.saturating_add(1);
                0
            }
        };
        match get_stats(slot.index) {
            Ok(per_cpu) => {
                let acc = sum_slot_stats(&per_cpu);
                out.push(slot_report(
                    plan,
                    slot,
                    acc,
                    rv_by_slot.remove(&slot.index).unwrap_or_default(),
                    internal_calls,
                ));
            }
            Err(()) => {
                unread_stats = unread_stats.saturating_add(1);
                rv_by_slot.remove(&slot.index);
                out.push(slot_report(
                    plan,
                    slot,
                    SlotStats::ZERO,
                    BTreeMap::new(),
                    internal_calls,
                ));
            }
        }
    }
    (
        out,
        LegacySlotGaps {
            unread_stats,
            rv_failed: false,
            unread_internal,
            internal_absent: false,
        },
    )
}

/// Published `nest_untracked`: kernel cell total (BPF-written only)
/// plus userspace-retained publication failures, saturating. A pure
/// sum over the total read at this seam: no userspace write exists
/// that could erase a kernel bump.
pub(crate) fn derive_nest_untracked(kernel_total: u64, publication_failures: u64) -> u64 {
    kernel_total.saturating_add(publication_failures)
}

/// The kernel evidence from its EVIDENCE cells: an unread one reads 0 and
/// sets its bit in `unknown_cells`, next to the bits of the control cells.
/// `publication_failures` are the userspace `SLOT_OBJECT` publication
/// failures the session retained.
pub(crate) fn evidence_from_cells(
    cell: impl Fn(u32) -> Result<u64, ()>,
    publication_failures: u64,
    control: KernelControl,
    control_unknown: u64,
) -> KernelEvidence {
    let mut evidence = KernelEvidence {
        control,
        unknown_cells: control_unknown,
        ..Default::default()
    };
    for (_, bit, place) in LEGACY_UNKNOWN_CELLS {
        let Some((index, field)) = place else {
            continue;
        };
        match cell(*index) {
            Ok(value) => *field(&mut evidence) = value,
            Err(()) => evidence.unknown_cells |= bit,
        }
    }
    evidence.nest_untracked = derive_nest_untracked(evidence.nest_untracked, publication_failures);
    evidence
}

/// Compose one legacy aggregate read from scripted inputs: RV entries fold
/// first, then per-slot STATS, and the RV failure flag rides the returned
/// gaps together with the unread-STATS count. Internal counts ride the
/// fallible `get_internal`: a failed per-slot read reports zero as
/// unknown with an `unread_internal` gap, never as exact (a missing map
/// reads zero through an `Ok` from the caller, which records absence
/// separately). [`read`] is this composition over live maps;
/// tests drive it directly.
fn compose_legacy_read(
    plan: &AttachPlan,
    get_stats: impl Fn(u32) -> Result<Vec<SlotStats>, ()>,
    entries: Vec<Result<(RvKey, u64), ()>>,
    get_internal: impl Fn(u32) -> Result<u64, ()>,
) -> (Vec<SlotReport>, LegacySlotGaps) {
    let (rv_map, rv_failed) = collect_legacy_rvs(entries);
    let flat: Vec<(RvKey, u64)> = rv_map
        .iter()
        .flat_map(|(slot, rvs)| {
            rvs.iter().map(|(rv, total)| {
                (
                    RvKey {
                        slot: *slot,
                        _pad: 0,
                        rv: *rv,
                    },
                    *total,
                )
            })
        })
        .collect();
    let (reports, mut gaps) = collect_legacy_reports(plan, get_stats, flat, get_internal);
    gaps.rv_failed = rv_failed;
    // The gaps count unread cells; the report lists functions: a function
    // whose hook was armed again has two cells and one row.
    (merge_slot_reports(reports), gaps)
}

/// Compose kernel control state from typed control reads with gaps: a
/// failed control read contributes nothing and sets its unknown bit, while
/// a missing map (`Ok(None)`, Inventory flavors) contributes nothing
/// without a gap bit. [`kernel_evidence`] is this composition over
/// live maps; tests drive it directly.
fn compose_legacy_controls(
    owner: Result<Option<ThreadOwnerControl>, ()>,
    cookie: Result<Option<ImageIdentityControl>, ()>,
    root: Result<Option<RootAffiliationControl>, ()>,
) -> (KernelControl, u64) {
    let mut unknown = 0u64;
    let owner = match owner {
        Ok(cell) => cell,
        Err(()) => {
            unknown |= LEGACY_UNKNOWN_OWNER;
            None
        }
    };
    let cookie = match cookie {
        Ok(cell) => cell,
        Err(()) => {
            unknown |= LEGACY_UNKNOWN_COOKIE;
            None
        }
    };
    let root = match root {
        Ok(cell) => cell,
        Err(()) => {
            unknown |= LEGACY_UNKNOWN_ROOT;
            None
        }
    };
    (KernelControl::from_cells(owner, cookie, root), unknown)
}

/// Fold slot reports that count the same function in the same file
/// into one aggregate row: two incarnations of one owned child (an
/// exec between them) retire one generation's slots and arm the
/// next, and the aggregate table must show the function once with
/// summed counts, not once per generation. Rows for different files,
/// different counter modes, different semantic authorization or
/// different output attribution stay apart: sharing a name never
/// merges two modules, counts never merge with timing rows,
/// unauthorized counts never publish under an authorized row, and one
/// sole owner's calls are never credited to another. The attribution
/// triple (owner, ambiguous, unresolved) is part of the key because
/// both renderers publish it verbatim: folding key-equal rows always
/// publishes the attribution every folded row already carried.
/// First-seen order is kept; a merged row keeps the first row's mode
/// alongside its identity fields, and sums every counter, bucket and
/// return tally.
pub fn merge_slot_reports(reports: Vec<SlotReport>) -> Vec<SlotReport> {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct Key {
        names: Vec<String>,
        aliased: bool,
        target: Option<(
            crate::discovery::identity::KernelFileIdentity,
            Option<String>,
        )>,
        file_offset: u64,
        mode: u8,
        semantic_authorized: bool,
        module: Option<ModuleId>,
        module_ambiguous: bool,
        module_unresolved: bool,
    }
    let mut index: BTreeMap<Key, usize> = BTreeMap::new();
    let mut merged: Vec<SlotReport> = Vec::with_capacity(reports.len());
    for report in reports {
        let key = Key {
            names: report.names.clone(),
            aliased: report.aliased,
            target: report
                .target_object
                .as_ref()
                .map(|target| (target.identity, target.sha256.clone())),
            file_offset: report.file_offset,
            mode: report.mode as u8,
            semantic_authorized: report.semantic_authorized,
            module: report.module,
            module_ambiguous: report.module_ambiguous,
            module_unresolved: report.module_unresolved,
        };
        let Some(position) = index.get(&key).copied() else {
            index.insert(key, merged.len());
            merged.push(report);
            continue;
        };
        let row = &mut merged[position];
        row.argument_reads = row.argument_reads.max(report.argument_reads);
        row.calls = row.calls.saturating_add(report.calls);
        row.errors = row.errors.saturating_add(report.errors);
        row.in_flight = row.in_flight.saturating_add(report.in_flight);
        row.internal_calls = row.internal_calls.saturating_add(report.internal_calls);
        row.total_ns = row.total_ns.saturating_add(report.total_ns);
        row.max_ns = row.max_ns.max(report.max_ns);
        for (slot, extra) in row.buckets.iter_mut().zip(report.buckets.iter()) {
            *slot = slot.saturating_add(*extra);
        }
        for (rv, count) in report.rv_counts {
            row.rv_counts
                .entry(rv)
                .and_modify(|total| *total = total.saturating_add(count))
                .or_insert(count);
        }
        row.ordinals.extend(report.ordinals);
        row.ordinals.sort();
        row.ordinals.dedup();
        row.unnamed_reasons.extend(report.unnamed_reasons);
        row.unnamed_reasons.sort();
        row.unnamed_reasons.dedup();
    }
    merged
}

/// Ring-loss projection of one evidence read: the exact ring loss,
/// or the typed unknown bitmask when the ring cell itself is unread.
/// Unrelated unknown cells never fail this projection: their bits ride
/// the evidence, and only the ring cell decides loss accounting.
pub(crate) fn ring_loss_from_evidence(evidence: &KernelEvidence) -> Result<u64, u64> {
    if evidence.unknown_cells & LEGACY_UNKNOWN_RING_LOSS != 0 {
        Err(evidence.unknown_cells)
    } else {
        Ok(evidence.ring_loss)
    }
}

/// One evidence read fit for the loss count: an unread cell is a typed
/// unknown, never a failed read. Only [`loss_read`] makes one, so the loss
/// report cannot be handed a read that fails as a unit.
pub(crate) struct LossRead(KernelEvidence);

impl LossRead {
    pub(crate) fn evidence(&self) -> &KernelEvidence {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn scripted(evidence: KernelEvidence) -> Self {
        Self(evidence)
    }
}

pub(crate) fn loss_read(session: &Session) -> Result<LossRead> {
    kernel_evidence(session).map(LossRead)
}

/// Events the kernel side could not reserve ring buffer space for,
/// summed across CPUs. A nonzero count means the capture dropped
/// events — `STATS`/`RV_COUNTS` still saw them, but the per-call detail
/// in `EVENTS` is incomplete. Read with per-cell gaps: an unread
/// unrelated cell reads 0 as unknown without failing the loss count;
/// only a missing map or an unread ring cell itself fails.
pub fn lost_events(session: &Session) -> Result<u64> {
    let read = loss_read(session)?;
    ring_loss_from_evidence(read.evidence()).map_err(|unknown| {
        anyhow::anyhow!("EVIDENCE ring_loss cell unread (unknown_cells={unknown:#x})")
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelEvidence {
    pub ring_loss: u64,
    pub start_insert_failures: u64,
    pub unmatched_returns: u64,
    pub rv_update_failures: u64,
    pub cgroup_scope_failures: u64,
    pub semantic_capture_failures: u64,
    pub template_tail_failures: u64,
    pub unregistered_mechanisms: u64,
    pub abi_refusals: u64,
    /// Same-object nested entries suppressed as internal (v081):
    /// counted once at their outer call, never in app totals.
    pub nest_suppressed: u64,
    /// Entries counted without nesting checks (v081): the thread
    /// stack was full or the NEST insert failed; same-provider
    /// nesting among them may still be double-counted. Mixed unit:
    /// also carries userspace-retained `SLOT_OBJECT` publication
    /// failures (see `derive_nest_untracked`); the kernel cell part
    /// is written only by BPF.
    pub nest_untracked: u64,
    /// Native control cells, read with every snapshot (see [`KernelControl`]).
    pub control: KernelControl,
    /// Bitmask of cells that read 0 as unknown, not exact (see
    /// [`LEGACY_UNKNOWN_CELLS`]). Zero when every cell read cleanly.
    pub unknown_cells: u64,
}

impl KernelEvidence {
    /// Every cell was read and none says that capture lost something.
    pub(crate) fn clean(&self) -> bool {
        self.unknown_cells == 0
            && counter_collector::counter_loss_cells(self)
                .iter()
                .all(|&count| count == 0)
    }

    /// A failed read leaves every evidence and control cell unread.
    pub(crate) fn unknown() -> Self {
        Self {
            unknown_cells: LEGACY_UNKNOWN_ALL,
            ..Self::default()
        }
    }
}

/// Combined gaps from one legacy read: unread STATS slots, an RV-table
/// failure flag, and unknown kernel-evidence cells. All zeros/false/empty
/// when the read was exact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LegacyReadGaps {
    pub slots: LegacySlotGaps,
    pub unknown_evidence: u64,
}

impl LegacyReadGaps {
    /// The `legacy_collection` object of a report: counts and finite names
    /// only, absent when the read was exact.
    pub(crate) fn collection(&self) -> Option<serde_json::Value> {
        (!self.is_clean()).then(|| {
            serde_json::json!({
                "unread_stats": self.slots.unread_stats,
                "rv_failed": self.slots.rv_failed,
                "unread_internal": self.slots.unread_internal,
                "unknown_evidence": self.unknown_names(),
            })
        })
    }

    /// The same for the coverage line.
    pub(crate) fn unread_text(&self) -> String {
        let mut unread = Vec::new();
        if self.slots.unread_stats > 0 {
            unread.push(format!("function calls ({})", self.slots.unread_stats));
        }
        if self.slots.rv_failed {
            unread.push("return values".to_string());
        }
        if self.slots.unread_internal > 0 {
            unread.push(format!("internal calls ({})", self.slots.unread_internal));
        }
        if self.unknown_evidence == LEGACY_UNKNOWN_ALL {
            unread.push("every loss counter".to_string());
        } else {
            unread.extend(self.unknown_names().into_iter().map(str::to_string));
        }
        format!("counters not read, so unknown: {}", unread.join(", "))
    }

    pub(crate) fn is_clean(&self) -> bool {
        self.slots.unread_stats == 0
            && !self.slots.rv_failed
            && self.slots.unread_internal == 0
            && self.unknown_evidence == 0
    }

    /// Promote a missing INTERNAL map to a typed gap when the kernel
    /// evidence proves suppressions (nonzero cell, or cell unread):
    /// per-slot zeros are then unknown, never exact.
    pub(crate) fn note_internal_absence(&mut self, kernel: &KernelEvidence, slot_count: u64) {
        let unknown = kernel.unknown_cells & LEGACY_UNKNOWN_NEST_SUPPRESSED != 0;
        if self.slots.internal_absent && (kernel.nest_suppressed > 0 || unknown) {
            self.slots.unread_internal = self.slots.unread_internal.max(slot_count);
        }
    }

    pub(crate) fn unknown_names(&self) -> Vec<&'static str> {
        LEGACY_UNKNOWN_CELLS
            .iter()
            .filter(|(_, bit, _)| self.unknown_evidence & bit != 0)
            .map(|(name, ..)| *name)
            .collect()
    }
}

/// Legacy aggregate read with per-slot gaps: one unread STATS slot reports
/// zero as unknown with a gap count, one bad RV entry is skipped with an RV
/// flag, and the rest stays exact. Missing STATS/RV maps remain fatal (the
/// data source itself is gone).
pub(crate) fn read(
    session: &Session,
    plan: &AttachPlan,
) -> Result<(Vec<SlotReport>, LegacySlotGaps)> {
    let stats: PerCpuArray<_, SlotStats> = PerCpuArray::try_from(
        crate::bpf_maps::counters::slot_stats::map(&session.ebpf).context("STATS map")?,
    )?;
    let rvs: PerCpuHashMap<_, RvKey, u64> = PerCpuHashMap::try_from(
        session
            .ebpf
            .map(map_key!("RV_COUNTS"))
            .context("RV_COUNTS map")?,
    )?;
    let internal: Option<PerCpuArray<_, u64>> = session
        .ebpf
        .map(map_key!("INTERNAL"))
        .and_then(|map| PerCpuArray::try_from(map).ok());
    let mut entries = Vec::new();
    for entry in rvs.iter() {
        match entry {
            Ok((key, per_cpu)) => {
                entries.push(Ok((key, saturating_total(per_cpu.iter().copied()))));
            }
            Err(_) => {
                entries.push(Err(()));
            }
        }
    }
    let (reports, mut gaps) = compose_legacy_read(
        plan,
        |index| {
            stats
                .get(&index, 0)
                .map(|per_cpu| per_cpu.iter().copied().collect::<Vec<_>>())
                .map_err(|_| ())
        },
        entries,
        |index| match internal.as_ref() {
            None => Ok(0),
            Some(map) => cell_total(map, index).map_err(|_| ()),
        },
    );
    gaps.internal_absent = internal.is_none();
    Ok((reports, gaps))
}

/// Typed control reads with gaps: a control cell reads Ok(None) for map
/// absence (Inventory flavors, no gap bit) and Err for get failures (gap).
fn read_legacy_controls(session: &Session) -> (KernelControl, u64) {
    let (control, unknown) = compose_legacy_controls(
        crate::bpf_maps::identity_controls::thread_owner::report_cell(&session.ebpf)
            .map_err(|_| ()),
        crate::bpf_maps::identity_controls::cookie::report_cell(&session.ebpf).map_err(|_| ()),
        root_cell(session).map_err(|_| ()),
    );
    notice_kernel_control(&control);
    (control, unknown)
}

/// Kernel evidence with per-cell unknowns: one unread EVIDENCE or control
/// cell reads 0 as unknown with its bit, and the rest stays exact. A missing
/// EVIDENCE map remains fatal; missing control maps (Inventory flavors)
/// contribute nothing without a gap bit.
pub(crate) fn kernel_evidence(session: &Session) -> Result<KernelEvidence> {
    let evidence: PerCpuArray<_, u64> = PerCpuArray::try_from(
        crate::bpf_maps::counters::evidence::map(&session.ebpf).context("EVIDENCE map")?,
    )?;
    let read = |index: u32| -> Result<u64, ()> { cell_total(&evidence, index).map_err(|_| ()) };
    let (control, control_unknown) = read_legacy_controls(session);
    Ok(evidence_from_cells(
        read,
        session.slot_object_failures(),
        control,
        control_unknown,
    ))
}

/// L4b loader snapshot from a live session: the gate control cell mapped
/// through the approved counter contract. `None` when this build carries
/// no gate, the map is absent, or the cell is unpublished or malformed.
/// Staged read path; no evidence linkage.
pub fn loader_transitions(session: &Session) -> Result<Option<LoaderTransitions>> {
    Ok(LoaderTransitions::from_control(
        session.loader_gate_control()?,
    ))
}

/// L4b image snapshot from a live session: the bank-select word plus both
/// bank watermarks, derived without spending a ticket. `None` unless the
/// producer and both controls are present and valid. Staged read path; no
/// evidence linkage.
pub fn image_transitions(session: &Session) -> Result<Option<ImageTransitions>> {
    let select = session.image_bank_select()?;
    let bank_a = crate::bpf_maps::identity_controls::cookie::report_cell(&session.ebpf)?;
    let bank_b = session.bank_b_control()?;
    Ok(ImageTransitions::from_cells(select, bank_a, bank_b))
}

/// One slot's STATS over all CPUs; counts and times stop at `u64::MAX`.
pub(crate) fn sum_slot_stats<'a>(per_cpu: impl IntoIterator<Item = &'a SlotStats>) -> SlotStats {
    let mut acc = SlotStats::ZERO;
    for cpu in per_cpu {
        acc.entered = acc.entered.saturating_add(cpu.entered);
        acc.returned = acc.returned.saturating_add(cpu.returned);
        acc.errors = acc.errors.saturating_add(cpu.errors);
        acc.total_ns = acc.total_ns.saturating_add(cpu.total_ns);
        acc.max_ns = acc.max_ns.max(cpu.max_ns);
        for (total, bucket) in acc.buckets.iter_mut().zip(cpu.buckets) {
            *total = total.saturating_add(bucket);
        }
    }
    acc
}

/// Approximate quantile from log2 buckets: the lower bound of the bucket
/// containing the q-th observation. `q` is in (0.0, 1.0].
pub fn percentile_ns(buckets: &[u64; LATENCY_BUCKETS], q: f64) -> Option<u64> {
    let total = saturating_total(buckets.iter().copied());
    if total == 0 {
        return None;
    }
    let target = ((total as f64) * q).ceil() as u64;
    // Bucket i holds [2^(i-1), 2^i); bucket 0 holds exactly 0.
    let lower_bounds = buckets
        .iter()
        .enumerate()
        .map(|(i, count)| (if i == 0 { 0 } else { 1u64 << (i - 1) }, *count));
    value_at_rank(lower_bounds, target, None)
}

/// The nearest-rank `numerator / denominator` percentile of `samples` timed
/// events in `(upper bound, count)` buckets, in rising order. `max` is the
/// largest value that was seen: no percentile is above it, and it is the answer
/// for a rank above the last bucket, where it is the only bound there is.
pub(crate) fn percentile_upper_bound(
    buckets: impl IntoIterator<Item = (u64, u64)>,
    samples: u64,
    (numerator, denominator): (u64, u64),
    max: u64,
) -> Option<u64> {
    if samples == 0 {
        return None;
    }
    // 1-based, rounded up.
    let rank = samples
        .saturating_mul(numerator)
        .div_ceil(denominator)
        .max(1);
    let bounds = buckets
        .into_iter()
        .map(|(bound, count)| (bound.min(max), count));
    value_at_rank(bounds, rank, Some(max))
}

/// The value of the bucket that holds the `rank`th observation (from 1),
/// for `(value, count)` buckets in rising order. `above` is the answer when
/// the buckets hold fewer than `rank`: `None` says the quantile is unknown.
fn value_at_rank(
    buckets: impl IntoIterator<Item = (u64, u64)>,
    rank: u64,
    above: Option<u64>,
) -> Option<u64> {
    let mut seen = 0u64;
    for (value, count) in buckets {
        seen = seen.saturating_add(count);
        if seen >= rank {
            return Some(value);
        }
    }
    above
}

#[cfg(test)]
mod tests;
