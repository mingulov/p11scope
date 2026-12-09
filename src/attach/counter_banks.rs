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

pub(crate) const BANK_CONFIG: u64 = 0x1800_0102;
const COUNTS_GROWTH_V2_CONFIG: u64 = 0x0200_0018_0010_0200;
const TIMESTAMPS_GROWTH_V2_CONFIG: u64 = 0x0200_0028_0010_0200;
const LATENCY_GROWTH_V2_CONFIG: u64 = 0x0200_0128_0010_0200;
const BANKS: usize = 2;
const GROWTH_BANKS: usize = 16;
pub(super) const PROGRAMS: [&str; 2] = ["p11_counter_bank_entry", "p11_counter_bank_return"];

/// Sticky `COUNTER_BANK_FAULT` bits, matching the native bank programs.
/// Route/start faults fail the read; an RV-only fault keeps endpoint
/// counts exact while the RV table is a lower bound.
pub(crate) const BANK_ROUTE_FAULT: u64 = 1;
pub(crate) const BANK_START_FAULT: u64 = 2;
pub(crate) const BANK_RV_FAULT: u64 = 4;
/// Retired (reserved) scope-fault bit: the bank programs never set it —
/// a scope loss counts an unmatched return instead — and the reader
/// ignores it. The value stays reserved so the ABI bit keeps its place.
pub(crate) const BANK_SCOPE_FAULT: u64 = 8;

/// Caller-requested allocation envelope. Payload capacities and this explicit
/// metadata allowance are charged; neither is process RSS or a guarantee of
/// total kernel memory. FD slots are a caller reservation, not an OS limit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BankReservation {
    pub(crate) retained_bytes: usize,
    pub(crate) transient_bytes: usize,
    pub(crate) metadata_bytes: usize,
    pub(crate) file_descriptors: usize,
}

impl BankReservation {
    fn charges(self) -> Result<(usize, usize), BankRefusal> {
        if self.retained_bytes == 0
            || self.transient_bytes == 0
            || self.metadata_bytes == 0
            || self.file_descriptors == 0
        {
            return Err(BankRefusal::Budget);
        }
        Ok((
            self.retained_bytes
                .checked_add(self.metadata_bytes)
                .ok_or(BankRefusal::Budget)?,
            self.transient_bytes,
        ))
    }
}

/// Engine-built counter capture request: the mode to prepare, the
/// preparation envelope, and the capture pool reserver funding the terminal
/// hold, keepalive and load overlap. The Engine mints one per counter
/// capture from its own pool; preparation runs inside the Session start
/// chain so the FD raise covers it.
pub(crate) struct CounterSpec {
    mode: CounterMode,
    reservation: BankReservation,
    reserve: SemanticResourceReserver,
}

impl CounterSpec {
    pub(crate) fn new(
        mode: CounterMode,
        reservation: BankReservation,
        reserve: SemanticResourceReserver,
    ) -> Self {
        Self {
            mode,
            reservation,
            reserve,
        }
    }

    /// Production envelope: the proven growth-cell base (retained,
    /// transient, metadata) with FDs for the host CPU count plus the
    /// 512-endpoint stage. Preparation validates the floors; the capture
    /// pool funds the charges.
    pub(crate) fn for_production(
        mode: CounterMode,
        cpus: usize,
        reserve: SemanticResourceReserver,
    ) -> Result<Self, BankRefusal> {
        if cpus == 0 {
            return Err(BankRefusal::Topology);
        }
        let file_descriptors = cpus
            .checked_mul(4)
            .and_then(|n| n.checked_add(512))
            .ok_or(BankRefusal::Budget)?;
        Ok(Self::new(
            mode,
            BankReservation {
                retained_bytes: 128 * 1024 * 1024,
                transient_bytes: 64 * 1024 * 1024,
                metadata_bytes: 32 * 1024 * 1024,
                file_descriptors,
            },
            reserve,
        ))
    }

    pub(crate) fn mode(self) -> CounterMode {
        self.mode
    }

    /// Production preparation: the embedded object for the spec mode with
    /// the real kernel probe and the real CPU count.
    pub(super) fn prepare(
        &self,
        backend: crate::attach::AttachBackend,
    ) -> Result<CounterPreparation<'static>> {
        self.prepare_with_probe_and_cpus(backend, crate::attach::kernel_bpf_loop_probe, None)
    }

    /// Preparation with an injected probe verdict and CPU count, so tests
    /// pin the envelope deterministically on any kernel.
    pub(super) fn prepare_with_probe_and_cpus(
        &self,
        backend: crate::attach::AttachBackend,
        probe: impl FnOnce() -> BpfLoopVerdict,
        cpus_override: Option<usize>,
    ) -> Result<CounterPreparation<'static>> {
        CounterPreparation::new_with_backend_probe_and_cpus(
            counter_object_for_mode(self.mode),
            self.reservation,
            &self.reserve,
            backend,
            probe,
            cpus_override,
        )
    }
}

// Mirrors the already-verified native proof layouts, without changing that ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BankMetadata {
    pub(crate) transaction: u64,
    pub(crate) mask: u64,
    pub(crate) logical_slot: u32,
    pub(crate) cells: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BankCommit {
    pub(crate) mask: u64,
    pub(crate) configuration: u64,
}

// SAFETY: repr(C), fully initialized integer fields, with no padding or pointers.
unsafe impl aya::Pod for BankMetadata {}
// SAFETY: repr(C), two initialized u64 fields, with no padding or pointers.
unsafe impl aya::Pod for BankCommit {}
const _: () = {
    assert!(size_of::<BankMetadata>() == 24);
    assert!(size_of::<BankCommit>() == 16);
};

/// Format2 records remain distinct from the independently validated format1 ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CountsBankRoute {
    transaction: u64,
    first: u32,
    end: u32,
    bank: u32,
    cell: u32,
    inner_id: u32,
    reserved_zero: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CountsBankCommit {
    first: u32,
    end: u32,
    configuration: u64,
}

// SAFETY: repr(C), initialized integers only; the checks below exclude padding.
unsafe impl aya::Pod for CountsBankRoute {}
// SAFETY: repr(C), initialized integers only; the checks below exclude padding.
unsafe impl aya::Pod for CountsBankCommit {}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<CountsBankRoute>() == 32);
    assert!(offset_of!(CountsBankRoute, transaction) == 0);
    assert!(offset_of!(CountsBankRoute, first) == 8);
    assert!(offset_of!(CountsBankRoute, end) == 12);
    assert!(offset_of!(CountsBankRoute, bank) == 16);
    assert!(offset_of!(CountsBankRoute, cell) == 20);
    assert!(offset_of!(CountsBankRoute, inner_id) == 24);
    assert!(offset_of!(CountsBankRoute, reserved_zero) == 28);
    assert!(size_of::<CountsBankCommit>() == 16);
    assert!(offset_of!(CountsBankCommit, first) == 0);
    assert!(offset_of!(CountsBankCommit, end) == 4);
    assert!(offset_of!(CountsBankCommit, configuration) == 8);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BankExtent {
    pub(crate) first: u32,
    pub(crate) end: u32,
}

impl BankExtent {
    fn checked(first: u32, end: u32, limit: u32) -> Result<Self, BankRefusal> {
        if first >= end || end > limit {
            return Err(BankRefusal::Shape(BankShapeCause::ExtentBounds));
        }
        Ok(Self { first, end })
    }

    fn len(self) -> usize {
        (self.end - self.first) as usize
    }

    fn legacy_mask(self) -> Result<u64, BankRefusal> {
        Self::checked(self.first, self.end, BANKS as u32)?;
        Ok(((1u64 << self.end) - 1) & !((1u64 << self.first) - 1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BankGeometry {
    mode: CounterMode,
    banks: u32,
    cells: u32,
    configuration: u64,
}

impl BankGeometry {
    fn legacy() -> Self {
        Self {
            mode: CounterMode::Counts,
            banks: 2,
            cells: 1,
            configuration: BANK_CONFIG,
        }
    }

    fn checked(mode: CounterMode, banks: u32, cells: u32) -> Result<Self, BankRefusal> {
        if (banks, cells) != (16, 512) || banks.checked_mul(cells) != Some(8192) {
            return Err(BankRefusal::Shape(BankShapeCause::GeometryDims));
        }
        Ok(Self {
            mode,
            banks,
            cells,
            configuration: match mode {
                CounterMode::Counts => COUNTS_GROWTH_V2_CONFIG,
                CounterMode::Timestamps => TIMESTAMPS_GROWTH_V2_CONFIG,
                CounterMode::Latency => LATENCY_GROWTH_V2_CONFIG,
            },
        })
    }

    fn mode(self) -> CounterMode {
        self.mode
    }

    fn is_legacy(self) -> bool {
        self == Self::legacy()
    }

    fn validate(self) -> Result<(), BankRefusal> {
        if self.is_legacy() || Self::checked(self.mode, self.banks, self.cells) == Ok(self) {
            Ok(())
        } else {
            Err(BankRefusal::Shape(BankShapeCause::GeometryInvalid))
        }
    }

    fn selected(profile: &str) -> Result<Self, BankRefusal> {
        match profile {
            "counts-bank-proof" => Ok(Self::legacy()),
            "counts-bank-growth-v2" => Self::checked(CounterMode::Counts, 16, 512),
            "timestamps-bank-growth-v2" => Self::checked(CounterMode::Timestamps, 16, 512),
            "latency-bank-growth-v2" => Self::checked(CounterMode::Latency, 16, 512),
            _ => Err(BankRefusal::Shape(BankShapeCause::UnknownProfile)),
        }
    }

    fn logical_slots(self) -> usize {
        if self.is_legacy() {
            512
        } else {
            self.limit() as usize
        }
    }

    fn rv_keys(self) -> usize {
        if self.is_legacy() { 4096 } else { 65536 }
    }

    fn limit(self) -> u32 {
        // Both constructors accept only the two closed, checked geometries.
        self.banks * self.cells
    }

    fn locate(self, slot: u32) -> Result<(u32, u32), BankRefusal> {
        if slot >= self.limit() {
            return Err(BankRefusal::Shape(BankShapeCause::SlotOutsideLimit));
        }
        Ok((slot / self.cells, slot % self.cells))
    }

    fn bank_payload_bytes(self, cpus: usize) -> Result<usize, BankRefusal> {
        if cpus == 0 {
            return Err(BankRefusal::Topology);
        }
        (self.cells as usize)
            .checked_mul(self.mode.stats_bytes() as usize)
            .and_then(|bytes| bytes.checked_mul(cpus))
            .ok_or(BankRefusal::Budget)
    }
}

/// Per-capture kernel map memory cap, default 256 MiB. It covers the fixed
/// precharge (RV keys, START, STATS) plus every bank. This is kernel map
/// bytes, not RSS. No CLI override in v0.5.0.
pub(crate) const COUNTER_MAP_MEMORY_LIMIT: usize = 256 * 1024 * 1024;

/// Shared return-value key pool for counter reads: every growth geometry
/// publishes at most this many RV keys. Read limits pin here.
pub(crate) const COUNTER_RV_KEY_POOL: usize = 65536;

/// Fixed kernel map bytes: RV_COUNTS plus START plus STATS, with P possible
/// CPUs. RV is a preallocated PERCPU_HASH charged like `configured_payload`
/// for type 5 (key plus aligned value times P, times entries); START is a
/// plain HASH like type 1; STATS is a PERCPU_ARRAY like type 6. The aggregate
/// template stays 24 bytes in every mode; only bank cells vary. Growth
/// constants dominate legacy (RV 4096), which never occurs in production.
pub(crate) fn counter_fixed_map_bytes(cpus: usize) -> Result<usize, BankRefusal> {
    if cpus == 0 {
        return Err(BankRefusal::Topology);
    }
    let rv = 16usize
        .checked_add(8usize.checked_mul(cpus).ok_or(BankRefusal::Budget)?)
        .and_then(|per| per.checked_mul(65536))
        .ok_or(BankRefusal::Budget)?;
    let start = 304usize.checked_mul(16384).ok_or(BankRefusal::Budget)?;
    let stats = 4usize
        .checked_add(24usize.checked_mul(cpus).ok_or(BankRefusal::Budget)?)
        .and_then(|per| per.checked_mul(512))
        .ok_or(BankRefusal::Budget)?;
    rv.checked_add(start)
        .and_then(|total| total.checked_add(stats))
        .ok_or(BankRefusal::Budget)
}

/// Per-bank kernel map bytes for a counter mode: 512 cells times the
/// mode value size times P possible CPUs. This reuses the same
/// `bank_payload_bytes` the staging charge uses, never a second formula.
/// It intentionally equals the staging charge (key-excluded `512*B*P`, the
/// ruled parent §1 formula), not `configured_payload` for the inner
/// PERCPU_ARRAY: the 4-byte inner key there adds 2 KiB per bank (the type-6
/// arm adds the key; the `FORMAT2_MAPS` inner template is key 4, value B,
/// 512 entries). No ceiling moves: every current B (24/40/296) is a
/// multiple of 8, so alignment is identity and only the key differs.
pub(crate) fn counter_bank_map_bytes(mode: CounterMode, cpus: usize) -> Result<usize, BankRefusal> {
    BankGeometry::checked(mode, 16, 512)?.bank_payload_bytes(cpus)
}

/// Affordable bank count under the memory cap, capped at the 16-bank
/// geometry. Zero means the fixed precharge alone exceeds the cap.
pub(crate) fn counter_affordable_banks(
    mode: CounterMode,
    cpus: usize,
) -> Result<usize, BankRefusal> {
    let fixed = counter_fixed_map_bytes(cpus)?;
    let per_bank = counter_bank_map_bytes(mode, cpus)?;
    if fixed > COUNTER_MAP_MEMORY_LIMIT {
        return Ok(0);
    }
    if per_bank == 0 {
        return Err(BankRefusal::Budget);
    }
    Ok(((COUNTER_MAP_MEMORY_LIMIT - fixed) / per_bank).min(GROWTH_BANKS))
}

/// Affordable endpoint ceiling under the memory cap: banks times 512.
pub(crate) fn counter_affordable_endpoints(
    mode: CounterMode,
    cpus: usize,
) -> Result<usize, BankRefusal> {
    counter_affordable_banks(mode, cpus)?
        .checked_mul(512)
        .ok_or(BankRefusal::Budget)
}

/// Growth-gate check for a total bank count: fixed plus banks times
/// per-bank must fit the cap, else an atomic `BudgetExhausted` refusal
/// naming the `counter-memory-limit` token with needed and available bytes.
pub(crate) fn check_counter_map_memory(
    mode: CounterMode,
    cpus: usize,
    total_banks: usize,
) -> Result<(), BankRefusal> {
    check_counter_map_memory_for_geometry(BankGeometry::checked(mode, 16, 512)?, cpus, total_banks)
}

fn check_counter_map_memory_for_geometry(
    geometry: BankGeometry,
    cpus: usize,
    total_banks: usize,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    if total_banks > GROWTH_BANKS {
        return Err(BankRefusal::Shape(BankShapeCause::GeometryDims));
    }
    let fixed = counter_fixed_map_bytes(cpus)?;
    let per_bank = geometry.bank_payload_bytes(cpus)?;
    let banks_bytes = total_banks
        .checked_mul(per_bank)
        .ok_or(BankRefusal::Budget)?;
    let needed = fixed.checked_add(banks_bytes).ok_or(BankRefusal::Budget)?;
    if needed > COUNTER_MAP_MEMORY_LIMIT {
        return Err(BankRefusal::BudgetExhausted {
            resource: "counter-memory-limit",
            needed: u64::try_from(needed).map_err(|_| BankRefusal::Budget)?,
            available: u64::try_from(COUNTER_MAP_MEMORY_LIMIT).map_err(|_| BankRefusal::Budget)?,
        });
    }
    Ok(())
}

/// Preflight for a requested endpoint count: refuses with the
/// `counter-memory-limit` token naming the mode, P, fixed bytes, per-bank
/// bytes and the affordable endpoint ceiling.
pub(crate) fn check_counter_endpoints_fit(
    mode: CounterMode,
    cpus: usize,
    endpoints: usize,
) -> Result<(), String> {
    let fixed = counter_fixed_map_bytes(cpus)
        .map_err(|reason| format!("counter-memory-limit: cannot size fixed maps: {reason:?}"))?;
    let per_bank = counter_bank_map_bytes(mode, cpus)
        .map_err(|reason| format!("counter-memory-limit: cannot size banks: {reason:?}"))?;
    let ceiling = counter_affordable_endpoints(mode, cpus)
        .map_err(|reason| format!("counter-memory-limit: cannot size ceiling: {reason:?}"))?;
    if endpoints > ceiling {
        return Err(format!(
            "counter-memory-limit: mode {} P {cpus} fixed {fixed} bytes per-bank {per_bank} bytes affordable ceiling {ceiling} endpoints (requested {endpoints})",
            mode.name()
        ));
    }
    Ok(())
}

/// Read transient bytes for a counter scrape: the per-CPU scratch plus RV
/// staging plus membership and target checks. This replicates the reader's
/// `transient_bytes` plus its acquire extras exactly; the reader test pins
/// equality for every mode and CPU count.
pub(crate) fn counter_read_transient_bytes(
    mode: CounterMode,
    cpus: usize,
    rv_keys: usize,
    logical_slots: usize,
    row_count: usize,
) -> Result<usize, BankRefusal> {
    use p11scope_ebpf_common::RvKey;
    if cpus == 0 {
        return Err(BankRefusal::Topology);
    }
    let value = usize::try_from(mode.stats_bytes())
        .ok()
        .and_then(|value| value.checked_next_multiple_of(8))
        .ok_or(BankRefusal::Budget)?;
    let capacity = cpus
        .checked_next_power_of_two()
        .ok_or(BankRefusal::Budget)?
        .max(4);
    let cells = cpus
        .checked_mul(2)
        .and_then(|n| n.checked_add(capacity.checked_mul(2)?))
        .ok_or(BankRefusal::Budget)?;
    value
        .checked_mul(cells)
        .and_then(|n| n.checked_add(rv_keys.checked_mul(size_of::<(RvKey, u64)>())?))
        .and_then(|n| n.checked_add(5 * OWNED_ALLOCATION_PADDING))
        .and_then(|n| n.checked_add(logical_slots))
        .and_then(|n| n.checked_add(row_count.checked_mul(size_of::<AttachKey>())?))
        .and_then(|n| n.checked_add(2 * OWNED_ALLOCATION_PADDING))
        .ok_or(BankRefusal::Budget)
}

/// Conservative upper bound for one `ReadReservation` (row Vec plus RV
/// trees plus view overhead). The per-row 1024 bytes dominate `CounterRow`;
/// the tree formula matches the collector's node bound for `u64,u64`.
pub(crate) fn counter_read_storage_bytes(
    rows: usize,
    rv_keys: usize,
) -> Result<usize, BankRefusal> {
    let vector = rows
        .checked_mul(1024)
        .and_then(|n| n.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(BankRefusal::Budget)?;
    let node = 16usize
        .checked_add(11usize.checked_mul(16).ok_or(BankRefusal::Budget)?)
        .and_then(|n| n.checked_add(12 * 8))
        .and_then(|n| n.checked_add(OWNED_ALLOCATION_PADDING))
        .ok_or(BankRefusal::Budget)?;
    let tree = rv_keys
        .checked_add(rows)
        .and_then(|entries| entries.checked_add(8))
        .and_then(|entries| entries.checked_mul(node))
        .ok_or(BankRefusal::Budget)?;
    vector
        .checked_add(tree)
        .and_then(|n| n.checked_add(1024))
        .ok_or(BankRefusal::Budget)
}

/// Snapshot bytes for a published selection: rows plus indices plus
/// endpoint evidence plus the physical prefix and view overhead. Shared by
/// the live snapshot and the terminal reserve, so both move together.
pub(crate) fn counter_snapshot_bytes_for(
    published: usize,
    positions: usize,
) -> Result<usize, BankRefusal> {
    published
        .checked_mul(size_of::<PublishedRow>() + size_of::<u32>() + size_of::<(u64, u64, u64)>())
        .and_then(|n| n.checked_add(positions.checked_mul(size_of::<AttachKey>() + 1)?))
        .and_then(|n| n.checked_add(size_of::<CounterBankView>() + 5 * OWNED_ALLOCATION_PADDING))
        .ok_or(BankRefusal::Budget)
}

/// Terminal close bookkeeping: link retire, map close, keepalive drop and
/// the cleanup receipt. Fixed 4 MiB upper bound; the terminal hold keeps it
/// unspendable too. Derivation at the 8,192-endpoint ceiling, both backends
/// (Singles carries entry+return uprobes per endpoint; Multi reserves at
/// most two leaves per endpoint, `src/attach/counter_banks.rs:1089`): at
/// most 16,384 owned links transfer once, either through the foreground
/// terminal detach (`src/attach.rs:7620`, `src/attach.rs:1757`) or
/// `Session::drop` (`src/attach.rs:8681`), via `take_owned_links`
/// (`src/attach.rs:8513`, one `OwnedLink` per link) into one push-grown
/// worker batch (old+new backing <= 2x final: 16,384 x 72 x 2 + 32 =
/// 2,359,328), each boxed once by `retain_counter`
/// (`src/attach/cleanup_worker.rs:44`: 16,384 x (48 + 32) = 1,310,720),
/// plus one transient single-link Vec (80), retirement leases of at most
/// one `Arc` per slot (`src/attach.rs:1608`, `src/attach.rs:2359`: 8,192 x
/// 8 + 64 = 65,600) and a 4,096 receipt/batch allowance. Map close and
/// keepalive drop only free their precharged backing, and the production
/// closer is infallible `drop` (`src/attach/cleanup_worker.rs:640`), so the
/// receipt carries only fixed worker-level strings. Total 3,739,824 (72-
/// byte batch tuples, 48-byte links, 32-byte padding), rounded up to 4 MiB;
/// the dominance test recomputes it from `size_of`. Transfer-failure
/// strings (diagnostic only) are outside this figure.
pub(crate) const COUNTER_TERMINAL_CLEANUP_BYTES: usize = 4 * 1024 * 1024;

/// Terminal-read lease for the ceiling: storage plus transient at
/// (8192 rows, 65536 RV keys, P possible CPUs) plus the snapshot and
/// cleanup bookkeeping. Growth can never spend it.
pub(crate) fn counter_terminal_reserve_bytes(
    mode: CounterMode,
    cpus: usize,
) -> Result<usize, BankRefusal> {
    let storage = counter_read_storage_bytes(8192, 65536)?;
    let transient = counter_read_transient_bytes(mode, cpus, 65536, 8192, 8192)?;
    let snapshot = counter_snapshot_bytes_for(8192, 8192)?;
    storage
        .checked_add(transient)
        .and_then(|n| n.checked_add(snapshot))
        .and_then(|n| n.checked_add(COUNTER_TERMINAL_CLEANUP_BYTES))
        .ok_or(BankRefusal::Budget)
}

/// Typed counter budgets view. No public output yet; A2.10 renders it.
/// Endpoints come from the directory, RV/START limits from the geometry,
/// RV used from the reader's bounded iteration, FD soft from the OS, memory
/// from the fixed precharge plus allocated banks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterEndpointBudgets {
    pub published: usize,
    pub holes: usize,
    pub ceiling: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterRvBudgets {
    pub used: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterStartBudgets {
    pub limit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterFdBudgets {
    pub projected: usize,
    pub soft: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterMemoryBudgets {
    pub charged: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterBudgets {
    pub endpoints: CounterEndpointBudgets,
    pub rv_keys: CounterRvBudgets,
    pub start: CounterStartBudgets,
    pub fd: CounterFdBudgets,
    pub memory: CounterMemoryBudgets,
}

/// One private per-mode bank artifact of the default build. The load cell
/// stages each mode's sixteen inner maps from this table; preparation
/// selects the same embedded bytes by identity.
#[derive(Clone, Copy, Debug)]
#[cfg(test)]
struct BankModeArtifact {
    token: &'static str,
    object: &'static str,
    value_bytes: u32,
    configuration: u64,
}

#[cfg(test)]
const BANK_MODE_ARTIFACTS: [BankModeArtifact; 3] = [
    BankModeArtifact {
        token: "counts-bank-growth-v2",
        object: "p11scope-ebpf-counts-bank-growth-v2",
        value_bytes: 24,
        configuration: COUNTS_GROWTH_V2_CONFIG,
    },
    BankModeArtifact {
        token: "timestamps-bank-growth-v2",
        object: "p11scope-ebpf-timestamps-bank-growth-v2",
        value_bytes: 40,
        configuration: TIMESTAMPS_GROWTH_V2_CONFIG,
    },
    BankModeArtifact {
        token: "latency-bank-growth-v2",
        object: "p11scope-ebpf-latency-bank-growth-v2",
        value_bytes: 296,
        configuration: LATENCY_GROWTH_V2_CONFIG,
    },
];

#[cfg(test)]
fn bank_mode_artifact(token: &str) -> Result<BankModeArtifact, BankRefusal> {
    BANK_MODE_ARTIFACTS
        .iter()
        .find(|artifact| artifact.token == token)
        .copied()
        .ok_or(BankRefusal::Shape(BankShapeCause::TestArtifactUnknown))
}

/// The emitted growth token for a counter mode. Preparation admits a mode
/// only when its token is among the emitted outputs.
fn bank_growth_token(mode: CounterMode) -> &'static str {
    match mode {
        CounterMode::Counts => "counts-bank-growth-v2",
        CounterMode::Timestamps => "timestamps-bank-growth-v2",
        CounterMode::Latency => "latency-bank-growth-v2",
    }
}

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

/// Deterministic build gate, checked before the kernel probe (and before
/// the CLI policy resolves any object bytes): builds that omit counter
/// objects (`=0`, SMALL) refuse every mode with
/// `counter-mode-unavailable-in-build`. build.rs already folds the
/// profile into the emitted `ENABLED` flag, so this gate reads only the
/// emitted pair. P0 and unsafe-compiled builds embed identical bytes
/// and pass.
pub(crate) fn check_counter_build(enabled: &str, outputs: &str) -> Result<(), String> {
    if enabled != "1" {
        return Err("counter-mode-unavailable-in-build: this build omits counter objects".into());
    }
    if outputs.is_empty() {
        return Err("counter-mode-unavailable-in-build: counter objects were not emitted".into());
    }
    Ok(())
}

/// The embedded bank object for a counter mode. The Session pins its
/// selected object bytes to this embedded copy; omitted builds carry empty
/// statics and refuse through [`check_counter_build`] before any use.
pub(crate) fn counter_object_for_mode(mode: CounterMode) -> &'static [u8] {
    match mode {
        CounterMode::Counts => crate::EBPF_COUNTER_COUNTS_OBJECT,
        CounterMode::Timestamps => crate::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        CounterMode::Latency => crate::EBPF_COUNTER_LATENCY_OBJECT,
    }
}

/// Wide-build twin for privileged counter cells: builds that omit
/// counter objects (WIDE, SMALL) pin the exact documented build refusal
/// instead of running the positive path. The FULL-512 counter campaign
/// (`privileged-counter-flavor`) runs the positive arms on every push;
/// when 0.7.x restores wide companions, the `!= "1"` guards fall through
/// and these cells flip back to positive without edits.
#[cfg(test)]
pub(crate) fn assert_counter_build_omitted_twin(cell: &str) {
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
        "0",
        "{cell}: an omitted build emits ENABLED=0"
    );
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "",
        "{cell}: an omitted build emits no counter outputs"
    );
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert!(
            counter_object_for_mode(mode).is_empty(),
            "{cell}: {mode:?} must be omitted when disabled"
        );
    }
    assert_eq!(
        check_counter_build(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        )
        .unwrap_err(),
        "counter-mode-unavailable-in-build: this build omits counter objects",
        "{cell}: the omitted build refuses with its exact finite reason"
    );
    eprintln!("COUNTER_OMITTED cell={cell}");
}

struct StagedExtent {
    transaction: NonZeroU64,
    commit: CountsBankCommit,
    routes: Vec<(u32, CountsBankRoute)>,
    bank_ids: Vec<(u32, u32)>,
}

impl StagedExtent {
    #[cfg(test)]
    fn checked(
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

    fn checked_with(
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
enum CandidateCheck {
    Exact,
    Contradictory,
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitObservation {
    Absent,
    Exact,
    Contradictory,
    Unreadable,
}

/// The exact check behind a [`BankRefusal::Shape`]. One variant per refusal
/// origin, so diagnostics name the failing gate; the public refusal token
/// stays undifferentiated. Name-parameterized map funnels share the per-map
/// variants through a map-name mapper; every other site owns its variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BankShapeCause {
    AttachEndOverflow,
    AttachWithoutBanks,
    BankIndexOutsideGeometry,
    BanksMissingForView,
    BanksOuterShape,
    BindingGeometryChanged,
    CommitShape,
    ExtentBounds,
    FaultShape,
    GeometryDims,
    GeometryInvalid,
    HealthShape,
    InnerTemplateMissing,
    InnerTemplateShape,
    InsertCommitMissing,
    InsertCommitViewGrowth,
    InsertCommitViewLegacy,
    InsertInnerHeldVariant,
    InsertInnerOuterMissing,
    InsertInnerOuterView,
    InsertRouteMetaMissing,
    InsertRouteMetaViewGrowth,
    InsertRouteMetaViewLegacy,
    LegacyCommitConfig,
    LegacyRouteFields,
    MetaMapMissing,
    MetaShape,
    MetaViewGrowth,
    MetaViewLegacy,
    ObjectAmbiguous,
    ObjectUnknown,
    OuterNotHashOfMaps,
    PlanBudgetMismatch,
    PlanNotCounters,
    RemoveBankOuterMissing,
    RemoveBankOuterView,
    RemoveRouteMetaMissing,
    RemoveRouteMetaViewGrowth,
    RemoveRouteMetaViewLegacy,
    RoutingHeldVariant,
    RoutingRetainedBank,
    RvShape,
    SlotFileShape,
    SlotOutsideLimit,
    SnapshotGeometryChanged,
    StagedExtentMismatch,
    StagedGeometryChanged,
    StagedWithoutBanks,
    StartShape,
    StatsShape,
    TestArtifactUnknown,
    TestLegacyIndexInvalid,
    TestNonLegacyMask,
    TestReaderMetadataUnknown,
    TokenNotEmitted,
    UnknownMapShape,
    UnknownProfile,
    VerifyRetainedBank,
}

impl BankShapeCause {
    pub(crate) const ALL: [Self; 58] = [
        Self::AttachEndOverflow,
        Self::AttachWithoutBanks,
        Self::BankIndexOutsideGeometry,
        Self::BanksMissingForView,
        Self::BanksOuterShape,
        Self::BindingGeometryChanged,
        Self::CommitShape,
        Self::ExtentBounds,
        Self::FaultShape,
        Self::GeometryDims,
        Self::GeometryInvalid,
        Self::HealthShape,
        Self::InnerTemplateMissing,
        Self::InnerTemplateShape,
        Self::InsertCommitMissing,
        Self::InsertCommitViewGrowth,
        Self::InsertCommitViewLegacy,
        Self::InsertInnerHeldVariant,
        Self::InsertInnerOuterMissing,
        Self::InsertInnerOuterView,
        Self::InsertRouteMetaMissing,
        Self::InsertRouteMetaViewGrowth,
        Self::InsertRouteMetaViewLegacy,
        Self::LegacyCommitConfig,
        Self::LegacyRouteFields,
        Self::MetaMapMissing,
        Self::MetaShape,
        Self::MetaViewGrowth,
        Self::MetaViewLegacy,
        Self::ObjectAmbiguous,
        Self::ObjectUnknown,
        Self::OuterNotHashOfMaps,
        Self::PlanBudgetMismatch,
        Self::PlanNotCounters,
        Self::RemoveBankOuterMissing,
        Self::RemoveBankOuterView,
        Self::RemoveRouteMetaMissing,
        Self::RemoveRouteMetaViewGrowth,
        Self::RemoveRouteMetaViewLegacy,
        Self::RoutingHeldVariant,
        Self::RoutingRetainedBank,
        Self::RvShape,
        Self::SlotFileShape,
        Self::SlotOutsideLimit,
        Self::SnapshotGeometryChanged,
        Self::StagedExtentMismatch,
        Self::StagedGeometryChanged,
        Self::StagedWithoutBanks,
        Self::StartShape,
        Self::StatsShape,
        Self::TestArtifactUnknown,
        Self::TestLegacyIndexInvalid,
        Self::TestNonLegacyMask,
        Self::TestReaderMetadataUnknown,
        Self::TokenNotEmitted,
        Self::UnknownMapShape,
        Self::UnknownProfile,
        Self::VerifyRetainedBank,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BankRefusal {
    Shape(BankShapeCause),
    Topology,
    Allocated,
    Exhausted,
    Budget,
    /// A resource-exhaustion refusal that names what ran out: the resource,
    /// the needed total and the available budget, all finite. Only checks
    /// that compare a need against a limit use it; arithmetic-overflow and
    /// reserver refusals stay bare `Budget`.
    BudgetExhausted {
        resource: &'static str,
        needed: u64,
        available: u64,
    },
    Native,
    Ownership,
    Links,
    Commit,
    Quarantined,
}

/// Finite site names for bare `Topology` staging refusals. The refusal VALUE
/// stays a bare `BankRefusal` (every existing match keeps working); the name
/// travels alongside through the `_detailed` staging twins into the Session's
/// last-check slot, so an Engine counter start can say WHICH check failed
/// instead of reporting a bare `Topology`. Non-Topology refusals already
/// name themselves (`Shape` causes, `BudgetExhausted` resources) and carry
/// no check name.
const COUNTER_CHECK_PLAN_BUDGET: &str = "counter plan budget differs from the staged budget";
const COUNTER_CHECK_PLAN_CONSUMED: &str =
    "counter plan consumed prefix differs from the staged length";
const COUNTER_CHECK_PLAN_SHORTER: &str = "counter plan is shorter than the staged prefix";
const COUNTER_CHECK_PLAN_INDEX: &str = "counter plan slot indices are not dense";
const COUNTER_CHECK_PLAN_INACTIVE: &str = "counter plan has inactive fresh slots";
const COUNTER_CHECK_PLAN_KEY: &str = "counter plan slot differs from the staged key";
const COUNTER_CHECK_DUPLICATE: &str = "counter plan has duplicate physical endpoints";
const COUNTER_CHECK_ADOPT: &str = "counter plan cannot adopt the staged prefix";
const COUNTER_CHECK_SIZING_CPUS: &str = "counter stage sizing saw zero CPUs";
const COUNTER_CHECK_SESSION_STOPPED: &str = "counter session is stopping or detached";
const COUNTER_CHECK_BACKEND: &str = "counter banks backend differs from the session backend";
const COUNTER_CHECK_SCOPE: &str = "counter session scope is not one process or all processes";
const COUNTER_CHECK_UNCHANGED: &str = "counter pinned provider changed";
const COUNTER_CHECK_CPUS: &str = "counter CPU count changed since preparation";
const COUNTER_CHECK_CONSUME_POLICY: &str = "counter extent plan is not a counter plan";
const COUNTER_CHECK_CONSUME_EXTENT: &str = "counter extent does not cover the fresh tail";
const COUNTER_CHECK_CONSUME_FRONTIER: &str = "counter extent frontier moved";
const COUNTER_CHECK_CONSUME_TOPOLOGY: &str = "counter extent has inactive or misindexed slots";

/// Names a history-consumption refusal. Unreachable after `validate_plan`
/// passes (it proves the same policy, extent, frontier and activity facts),
/// so this only labels defense-in-depth.
fn consume_check_name(error: crate::plan::CounterHistoryError) -> &'static str {
    match error {
        crate::plan::CounterHistoryError::Policy => COUNTER_CHECK_CONSUME_POLICY,
        crate::plan::CounterHistoryError::Extent => COUNTER_CHECK_CONSUME_EXTENT,
        crate::plan::CounterHistoryError::Frontier => COUNTER_CHECK_CONSUME_FRONTIER,
        crate::plan::CounterHistoryError::Topology => COUNTER_CHECK_CONSUME_TOPOLOGY,
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitAck {
    Absent,
    Present(BankCommit),
    Unreadable,
}

#[derive(Clone, Copy, Debug)]
enum FdLimit {
    Finite(u64),
    Unlimited,
}

#[derive(Clone, Copy, Debug)]
struct FdSnapshot {
    soft_limit: FdLimit,
    observed_open: u64,
}

fn check_fd_headroom_with(
    required: usize,
    read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>,
) -> Result<(), BankRefusal> {
    let required = u64::try_from(required)
        .ok()
        .filter(|&n| n != 0)
        .ok_or(BankRefusal::Budget)?;
    let snapshot = read()?;
    let total = snapshot
        .observed_open
        .checked_add(required)
        .ok_or(BankRefusal::Budget)?;
    match snapshot.soft_limit {
        FdLimit::Finite(limit) if total > limit => Err(BankRefusal::BudgetExhausted {
            resource: "file descriptors",
            needed: total,
            available: limit,
        }),
        _ => Ok(()),
    }
}

fn read_fd_snapshot() -> Result<FdSnapshot, BankRefusal> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one initialized writable rlimit; no limit changes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(BankRefusal::Native);
    }
    let soft_limit = if limit.rlim_cur == libc::RLIM_INFINITY {
        FdLimit::Unlimited
    } else {
        FdLimit::Finite(limit.rlim_cur)
    };
    let entries = std::fs::read_dir("/proc/self/fd").map_err(|_| BankRefusal::Native)?;
    let mut observed_open = 0u64;
    for entry in entries {
        entry.map_err(|_| BankRefusal::Native)?;
        observed_open = observed_open.checked_add(1).ok_or(BankRefusal::Budget)?;
    }
    // The enumeration FD was counted conservatively and has now closed.
    Ok(FdSnapshot {
        soft_limit,
        observed_open,
    })
}

#[allow(clippy::too_many_arguments)] // One checked accounting function for directory and native ownership.
fn stage_requirements(
    geometry: BankGeometry,
    all_slots: &[Slot],
    fresh: BankExtent,
    old_capacity: usize,
    cpus: usize,
    new_banks: usize,
    provider_copies: usize,
    slot_copies: usize,
) -> Result<(usize, usize, usize, usize), BankRefusal> {
    geometry.validate()?;
    let value_bytes = geometry.mode().stats_bytes() as usize;
    let payload = geometry
        .bank_payload_bytes(cpus)?
        .checked_mul(new_banks)
        .ok_or(BankRefusal::Budget)?;
    let copies = all_slots[fresh.first as usize..fresh.end as usize]
        .iter()
        .try_fold(0usize, |bytes, slot| {
            bytes.checked_add(stage_slot_bytes(slot)?.checked_mul(slot_copies)?)
        })
        .and_then(|bytes| bytes.checked_add(provider_copies))
        .ok_or(BankRefusal::Budget)?;
    let table = all_slots
        .len()
        .checked_add(old_capacity)
        .and_then(|n| n.checked_mul(size_of::<BankPosition>()))
        .ok_or(BankRefusal::Budget)?;
    let side_node = 16
        + 11 * size_of::<(u32, crate::attach::ProbeSide)>()
        + 12 * size_of::<usize>()
        + OWNED_ALLOCATION_PADDING;
    let side_scratch = all_slots
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_mul(side_node))
        .ok_or(BankRefusal::Budget)?;
    let metadata = fresh
        .len()
        .checked_mul(2 * size_of::<(u32, CountsBankRoute)>())
        .and_then(|bytes| {
            bytes.checked_add(
                all_slots
                    .len()
                    .checked_mul(size_of::<AttachKey>() + size_of::<(u64, u64, u64)>())?,
            )
        })
        .and_then(|bytes| bytes.checked_add((fresh.first as usize).checked_mul(size_of::<u32>())?))
        .and_then(|bytes| {
            bytes.checked_add(
                (geometry.banks as usize)
                    .checked_mul(2 * size_of::<(u32, u32)>() + size_of::<Option<u32>>())?,
            )
        })
        .and_then(|bytes| bytes.checked_add(side_scratch))
        .and_then(|bytes| {
            bytes.checked_add(size_of::<StagedExtent>() + 16 * OWNED_ALLOCATION_PADDING)
        })
        .ok_or(BankRefusal::Budget)?;
    let retained = payload
        .checked_add(copies)
        .and_then(|n| n.checked_add(table))
        .ok_or(BankRefusal::Budget)?;
    let transient = copies
        .checked_add(table)
        .and_then(|n| n.checked_add(metadata.checked_mul(2)?))
        .and_then(|n| n.checked_add(cpus.checked_mul(4 * value_bytes)?))
        .ok_or(BankRefusal::Budget)?;
    // Singles retains two BPF-link FDs per endpoint, with one transient
    // perf FD during sequential attachment. Multi can bisect to the same
    // two-leaf-per-endpoint maximum and needs no perf FD, so this same
    // bound conservatively admits either backend. Links are offset-based,
    // so the count is scope-independent: cgroup/system sessions (pid-wide
    // links, membership enforced by the in-BPF scope gate) share this
    // bound. Provider owners share Arc<File>; observed_open already counts
    // old maps, links and providers. Map bytes above still cover every
    // possible CPU.
    // The caller reservation and readonly OS check remain independent; neither
    // atomically reserves FDs, and later EMFILE uses paid rollback/custody.
    let fds = fresh
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(new_banks))
        .and_then(|n| n.checked_add(1))
        .ok_or(BankRefusal::Budget)?;
    Ok((retained, transient, metadata, fds))
}

/// The four-field envelope comparison both staging prechecks apply: the
/// envelope must cover the required retained, transient, metadata and FD
/// charges, else the stage refuses `Budget`.
pub(crate) fn check_counter_stage_reservation(
    envelope: BankReservation,
    required: (usize, usize, usize, usize),
) -> Result<(), BankRefusal> {
    if envelope.retained_bytes < required.0
        || envelope.transient_bytes < required.1
        || envelope.metadata_bytes < required.2
        || envelope.file_descriptors < required.3
    {
        return Err(BankRefusal::Budget);
    }
    Ok(())
}

fn counter_allocation_bytes<T>(items: usize) -> Option<usize> {
    if items == 0 {
        Some(0)
    } else {
        items
            .checked_mul(size_of::<T>())?
            .checked_add(OWNED_ALLOCATION_PADDING)
    }
}

fn counter_vec_peak_bytes<T>(items: usize) -> Option<usize> {
    if items == 0 {
        return Some(0);
    }
    // Grow-by-two Vec backing, including simultaneous old/new requests and
    // the largest minimum nonzero capacity (u8's eight elements).
    items
        .max(8)
        .checked_mul(3)?
        .checked_mul(size_of::<T>())?
        .checked_add(3 * OWNED_ALLOCATION_PADDING)
}

fn counter_tree_bytes<K, V>(items: usize) -> Option<usize> {
    // Same pinned Rust1.99.1 B=6 internal-node bound as resources.rs. One
    // whole internal node per entry also dominates a sparse root/leaf tree.
    if std::mem::align_of::<K>() > 8 || std::mem::align_of::<V>() > 8 {
        return None;
    }
    let node = size_of::<K>()
        .checked_add(size_of::<V>())?
        .checked_mul(11)?
        .checked_add(16 + 12 * size_of::<usize>())?
        .checked_next_multiple_of(8)?
        .checked_add(OWNED_ALLOCATION_PADDING)?;
    items.checked_mul(node)
}

/// Additional Multi storage, beyond the common Counts stage: retained registry
/// backing, transient grouping/attach/rollback work, and retained leaf metadata.
/// This borrows caller facts and performs no allocation or native operation.
fn counter_multi_requirements(
    fresh: &[Slot],
    old_link_len: usize,
    old_link_capacity: usize,
) -> Result<(usize, usize, usize), BankRefusal> {
    if fresh.is_empty() || old_link_len > old_link_capacity {
        return Err(BankRefusal::Budget);
    }
    (|| -> Option<(usize, usize, usize)> {
        let count = fresh.len();
        let leaves = count.checked_mul(2)?;
        let new_len = old_link_len.checked_add(leaves)?;
        // Generic whole-bundle rollback rebuilds the retained Vec by pushing;
        // its backing must remain paid even after every candidate FD closes.
        let rollback_capacity = old_link_len.max(4).checked_mul(2)?;
        let retained_capacity = old_link_capacity.max(new_len).max(rollback_capacity);
        let retained =
            counter_allocation_bytes::<crate::attach::RegisteredLink>(retained_capacity)?;
        let metadata = leaves.checked_mul(
            size_of::<u32>()
                .checked_add(size_of::<std::os::fd::OwnedFd>())?
                .checked_add(2 * OWNED_ALLOCATION_PADDING)?
                .checked_add(size_of::<crate::attach::OwnedLink>() + OWNED_ALLOCATION_PADDING)?
                // attach_failures retains bounded per-site text. Three tuple
                // requests per entry dominate cumulative Vec growth/overlap;
                // earlier consumed extents keep their same metadata payment.
                .checked_add(
                    crate::attach::COUNTER_GROUP_DIAGNOSTIC_BYTES + OWNED_ALLOCATION_PADDING,
                )?
                .checked_add(3 * size_of::<(u32, String)>() + 3 * OWNED_ALLOCATION_PADDING)?,
        )?;

        let groups = counter_vec_peak_bytes::<crate::attach::StaticGroup>(count)?;
        let paths = count
            .checked_mul(crate::attach::COUNTER_ATTACH_PATH_BYTES + OWNED_ALLOCATION_PADDING)?;
        let build = counter_tree_bytes::<
            (std::path::PathBuf, &'static str),
            Vec<crate::attach::StaticGroupMember>,
        >(count)?
        .checked_add(groups)?
        .checked_add(counter_vec_peak_bytes::<crate::attach::StaticGroupMember>(
            leaves,
        )?)?
        .checked_add(count.checked_mul(2 * OWNED_ALLOCATION_PADDING)?)?
        .checked_add(paths.checked_mul(2)?)?;
        // Group building ends before cookie/program indexes and bisect work
        // begin. Charge their maximum, rather than summing disjoint phases.
        let live_members =
            counter_allocation_bytes::<crate::attach::StaticGroupMember>(count.checked_mul(4)?)?
                .checked_add(count.checked_mul(OWNED_ALLOCATION_PADDING)?)?;
        let runtime = [
            groups,
            live_members,
            paths,
            counter_tree_bytes::<u64, u32>(count)?,
            counter_tree_bytes::<&'static str, ()>(2)?,
            counter_tree_bytes::<&'static str, std::os::fd::RawFd>(2)?,
            counter_tree_bytes::<usize, ()>(count)?,
            counter_vec_peak_bytes::<(u64, u64)>(count.checked_mul(4)?)?,
            counter_vec_peak_bytes::<&crate::attach::StaticGroupMember>(count)?,
            counter_vec_peak_bytes::<usize>(count.checked_mul(3)?)?,
            counter_vec_peak_bytes::<Vec<usize>>(count)?,
            counter_vec_peak_bytes::<p11scope_bpf_multi::RefusedSite>(leaves)?,
            counter_vec_peak_bytes::<crate::attach::SlotCompletion>(count)?,
            counter_vec_peak_bytes::<crate::attach::MultiLinkBundle<()>>(leaves)?,
            counter_vec_peak_bytes::<crate::attach::pid_continuity::AttachRound>(count)?,
            counter_vec_peak_bytes::<u32>(count.checked_mul(4)?)?,
        ]
        .into_iter()
        .try_fold(0usize, |sum, bytes| sum.checked_add(bytes))?;
        let deep_members = fresh.iter().try_fold(0usize, |sum, slot| {
            // Inline Slot fields already live in the member Vec above. Moving
            // or sorting that Vec never clones its owned string backing.
            sum.checked_add(stage_slot_bytes(slot)?.checked_sub(size_of::<Slot>())?)
        })?;
        let rollback = [
            counter_vec_peak_bytes::<crate::attach::RegisteredLink>(new_len.checked_mul(2)?)?,
            counter_vec_peak_bytes::<bool>(new_len)?,
            counter_tree_bytes::<u32, ()>(leaves)?,
            counter_allocation_bytes::<crate::attach::RegisteredLink>(old_link_capacity)?,
        ]
        .into_iter()
        .try_fold(0usize, |sum, bytes| sum.checked_add(bytes))?;
        let transient = build.max(runtime).checked_add(deep_members)?.max(rollback);
        Some((retained, transient, metadata))
    })()
    .ok_or(BankRefusal::Budget)
}

fn check_counter_multi_reservation(
    envelope: BankReservation,
    base: (usize, usize, usize, usize),
    fresh: &[Slot],
    old_link_len: usize,
    old_link_capacity: usize,
) -> Result<(), BankRefusal> {
    let extra = counter_multi_requirements(fresh, old_link_len, old_link_capacity)?;
    let retained = base.0.checked_add(extra.0).ok_or(BankRefusal::Budget)?;
    let transient = base.1.checked_add(extra.1).ok_or(BankRefusal::Budget)?;
    let metadata = base.2.checked_add(extra.2).ok_or(BankRefusal::Budget)?;
    if envelope.retained_bytes < retained
        || envelope.transient_bytes < transient
        || envelope.metadata_bytes < metadata
        || envelope.file_descriptors < base.3
    {
        return Err(BankRefusal::Budget);
    }
    Ok(())
}

/// Upper bound on the `BankReservation` one `stage_counter_banks` call
/// charges, for Engine staging envelopes and harness envelopes. It runs the
/// same `stage_requirements` (plus the Multi storage check inputs) rather
/// than a second formula, so accounting changes move both sides together.
/// Every input must dominate the matching production value at staging time:
/// - `new_banks`: every bank the fresh extent spans (production counts only
///   the not-yet-allocated subset);
/// - `old_capacity`: at least `positions.capacity()` (the directory replaces
///   its positions vector every stage with exactly the staged length);
/// - `provider_copies`: at least the fresh slots'
///   `retained_target_copy_allocation_charge × 4` sum `NativeIo` charges;
/// - `multi_links`: at least the session link length and capacity (Multi
///   attaches at most two leaves per endpoint and reserves exactly that).
///
/// Slot copies use 16, the `NativeIo` charge, which dominates the directory
/// precheck's 4. `all_slots` must cover `first..end`. Callers add headroom
/// on top of the returned requirement.
#[allow(clippy::too_many_arguments)] // Explicit mirror of stage_requirements' checked inputs plus the Multi extent.
pub(crate) fn estimate_counter_stage_reservation(
    mode: CounterMode,
    banks: u32,
    cells: u32,
    all_slots: &[Slot],
    first: u32,
    end: u32,
    old_capacity: usize,
    cpus: usize,
    new_banks: usize,
    provider_copies: usize,
    multi_links: Option<(usize, usize)>,
) -> Result<BankReservation, BankRefusal> {
    let geometry = BankGeometry::checked(mode, banks, cells)?;
    let fresh = BankExtent::checked(first, end, geometry.limit())?;
    let base = stage_requirements(
        geometry,
        all_slots,
        fresh,
        old_capacity,
        cpus,
        new_banks,
        provider_copies,
        16,
    )?;
    let (retained, transient, metadata) = match multi_links {
        None => (base.0, base.1, base.2),
        Some((old_link_len, old_link_capacity)) => {
            let extra = counter_multi_requirements(
                &all_slots[first as usize..end as usize],
                old_link_len,
                old_link_capacity,
            )?;
            (
                base.0.checked_add(extra.0).ok_or(BankRefusal::Budget)?,
                base.1.checked_add(extra.1).ok_or(BankRefusal::Budget)?,
                base.2.checked_add(extra.2).ok_or(BankRefusal::Budget)?,
            )
        }
    };
    Ok(BankReservation {
        retained_bytes: retained,
        transient_bytes: transient,
        metadata_bytes: metadata,
        file_descriptors: base.3,
    })
}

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

#[derive(Clone, Copy)]
enum PositionState {
    Pending,
    Published(CountsBankRoute),
    NeverPublishedRetired,
}

#[derive(Clone, Copy)]
struct BankPosition {
    key: AttachKey,
    state: PositionState,
}

struct BankDirectory {
    geometry: BankGeometry,
    positions: Vec<BankPosition>,
    bank_ids: Vec<Option<u32>>,
    next_transaction: Option<NonZeroU64>,
    quarantined: bool,
    budget: Option<crate::capacity::CounterBudget>,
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

fn physical(slot: &Slot) -> AttachKey {
    AttachKey {
        object: slot.object,
        file_offset: slot.file_offset,
    }
}

/// Local pin IDs are labels, never cross-store provider identity. The same
/// allocation-free guard protects staging and the reader's row labels.
#[cfg(test)]
fn validate_provider_slots<'a>(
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

fn retained_binding(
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

fn validate_provider_union(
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
    fn growth_v2_for(mode: CounterMode) -> Self {
        Self {
            geometry: BankGeometry::checked(mode, 16, 512).expect("closed growth geometry"),
            ..Self::default()
        }
    }

    #[cfg(test)]
    fn counts_growth_v2() -> Self {
        Self::growth_v2_for(CounterMode::Counts)
    }

    fn allocated_high_water(&self) -> usize {
        self.positions.len()
    }

    fn published_indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.positions
            .iter()
            .enumerate()
            .filter_map(|(index, position)| {
                matches!(position.state, PositionState::Published(_)).then_some(index as u32)
            })
    }

    #[cfg(test)]
    fn legacy_published_mask(&self) -> Result<u64, BankRefusal> {
        if !self.geometry.is_legacy() {
            return Err(BankRefusal::Shape(BankShapeCause::TestNonLegacyMask));
        }
        legacy_indices_mask(self.published_indices())
    }

    fn validate_plan(&self, plan: &AttachPlan) -> Result<(), BankRefusal> {
        self.validate_plan_detailed(plan)
            .map_err(|(refusal, _)| refusal)
    }

    /// `validate_plan` with the failing `Topology` check named. The arms run
    /// in the original short-circuit order, so refusals are identical and
    /// only gain a name.
    fn validate_plan_detailed(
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

    fn validate_read_plan(&self, plan: &AttachPlan) -> Result<(), BankRefusal> {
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

    fn validate_reservation(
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

    fn stage_with(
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
    fn stage_with_detailed(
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

    fn stage_with_checked(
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

    fn quarantine(&mut self, transaction: u64, extent: BankExtent) -> BankPublication {
        self.quarantined = true;
        BankPublication::Quarantined {
            transaction,
            extent,
        }
    }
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

fn legacy_commit(commit: CountsBankCommit) -> Result<BankCommit, BankRefusal> {
    if commit.configuration != BANK_CONFIG {
        return Err(BankRefusal::Shape(BankShapeCause::LegacyCommitConfig));
    }
    let extent = BankExtent::checked(commit.first, commit.end, BANKS as u32)?;
    Ok(BankCommit {
        mask: extent.legacy_mask()?,
        configuration: BANK_CONFIG,
    })
}

fn legacy_route(slot: u32, route: CountsBankRoute) -> Result<BankMetadata, BankRefusal> {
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

fn stage_slot_bytes(slot: &Slot) -> Option<usize> {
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

pub(crate) struct BankHandle {
    pub(crate) map: Map,
    id: u32,
}

struct NativeCustody {
    banks: [Option<Arc<BankHandle>>; GROWTH_BANKS],
    providers: Vec<Option<RetainedInventoryTarget>>,
    // Last: all native handles and retained identity drop before their charges.
    charges: Vec<ResourceLease>,
}

impl NativeCustody {
    fn retain_charge(&mut self, charge: ResourceLease) {
        assert!(
            self.charges.len() < self.charges.capacity(),
            "preflight reserves every consumed extent holder"
        );
        self.charges.push(charge);
    }

    fn retain_targets(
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
    custody: Mutex<NativeCustody>,
    _base: ResourceLease,
}

impl CounterKeepalive {
    pub(crate) fn precharge(reserve: &SemanticResourceReserver, bytes: usize) -> Result<Arc<Self>> {
        Self::precharge_with_geometry(reserve, bytes, BankGeometry::legacy())
    }

    // One checked holder formula serves standalone precharge and preparation's
    // map/custody overlap. The latter already counts Self in its inline floor.
    fn allocation_bytes(geometry: BankGeometry) -> Result<usize> {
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

    fn precharge_with_geometry(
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

/// Crate-visible (6.15) so the selected-detail adapter can name the banks
/// handle its reserve/close entry points take. The handle's methods keep
/// their own narrow visibility; only the gate's reserve/close surface is
/// `pub(crate)`. No logic change: widening the handle type alone.
pub(crate) struct CounterBanks {
    directory: Arc<Mutex<BankDirectory>>,
    pub(super) keepalive: Arc<CounterKeepalive>,
    cpus: usize,
    geometry: BankGeometry,
    backend: crate::attach::AttachBackend,
    // Immutable geometry avoids reentering the Directory lock during stage.
    link_staging: Arc<AtomicU64>,
    terminal: Option<ResourceLease>,
    /// EVENTS ring each detail-window child is charged (and must load):
    /// `resolve_detail_child_ring_bytes` of the session's `--ring-bytes`.
    detail_child_ring_bytes: u32,
}

pub(super) struct CounterPreparation<'a> {
    pub(super) object: &'a [u8],
    pub(super) banks: CounterBanks,
    // Common loading/parsing and the pre-existing Session preparation execute
    // while the caller's explicit transient envelope is reserved.
    _scratch: ResourceLease,
}

fn configured_payload(map: &aya_obj::Map, cpus: usize) -> Option<usize> {
    let entries = map.max_entries() as usize;
    let key = map.key_size() as usize;
    let value = map.value_size() as usize;
    let bytes = match map.map_type() {
        1 | 2 | 3 | 8 | 9 | 12 | 13 => key.checked_add(value)?.checked_mul(entries)?,
        5 | 6 => key
            .checked_add(value.checked_next_multiple_of(8)?.checked_mul(cpus)?)?
            .checked_mul(entries)?,
        27 => entries,
        // TASK_STORAGE is dynamic, with the existing native owner reservation
        // ceiling; this is configured data capacity, not kernel slab usage.
        29 => key.checked_add(value)?.checked_mul(16_384 + 64)?,
        _ => return None,
    };
    match map.inner() {
        Some(inner) => bytes.checked_add(configured_payload(&inner, cpus)?),
        None => Some(bytes),
    }
}

impl<'a> CounterPreparation<'a> {
    fn new(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self> {
        Self::new_with_backend(
            object,
            envelope,
            reserve,
            crate::attach::AttachBackend::Singles,
        )
    }

    fn new_with_backend(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
    ) -> Result<Self> {
        Self::new_with_backend_and_probe(
            object,
            envelope,
            reserve,
            backend,
            crate::attach::kernel_bpf_loop_probe,
        )
    }

    fn new_with_backend_and_probe(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
        probe: impl FnOnce() -> BpfLoopVerdict,
    ) -> Result<Self> {
        Self::new_with_backend_probe_and_cpus(object, envelope, reserve, backend, probe, None)
    }

    fn new_with_backend_probe_and_cpus(
        object: &'a [u8],
        envelope: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
        probe: impl FnOnce() -> BpfLoopVerdict,
        cpus_override: Option<usize>,
    ) -> Result<Self> {
        // Deterministic build checks run before the kernel probe, so a WIDE
        // build on an old kernel reports the build refusal, not the kernel
        // token. Omitted objects (`=0`, SMALL, WIDE) refuse every mode here.
        check_counter_build(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        )
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
        // The 8192 owner cleanup calls helper 181 (bpf_loop, Linux 5.17+):
        // a kernel proven to lack it cannot run counter bank objects, so
        // preparation refuses before charging anything. An unproven probe
        // (no BPF privilege, unexpected errors) defers to the real load.
        match probe() {
            BpfLoopVerdict::Available | BpfLoopVerdict::Unknown(_) => {}
            BpfLoopVerdict::Unavailable(reason) => {
                anyhow::bail!("counter-mode-unavailable-on-kernel: {reason}")
            }
        }
        // The Session loads the embedded object for its mode: byte identity
        // against the embedded bank objects selects the mode (growth geometry
        // only; legacy has no embedded copy and never occurs in production).
        let geometry = production_geometry_for(object, env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"))
            .map_err(|_| anyhow::anyhow!("unsupported private counter artifact profile"))?;
        let (retained, transient) = envelope
            .charges()
            .map_err(|_| anyhow::anyhow!("invalid counter reservation"))?;
        // The memory preflight and the terminal reserve run before any pool
        // reservation, so a fixed-exceeds request fails before keepalive or
        // scratch can charge.
        // Production reads the host count; tests inject counts no host
        // reaches (fixed-exceeds preflight) through the seam.
        let cpus = match cpus_override {
            Some(cpus) => cpus,
            None => aya::util::nr_cpus().map_err(|(path, error)| {
                anyhow::Error::new(error)
                    .context(format!("reading possible counter CPUs at {path}"))
            })?,
        };
        ensure!(
            cpus != 0,
            "private counter preparation requires possible CPUs"
        );
        check_counter_endpoints_fit(geometry.mode(), cpus, 1)
            .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
        let terminal_bytes = counter_terminal_reserve_bytes(geometry.mode(), cpus)
            .map_err(|_| anyhow::anyhow!("counter terminal reserve overflow"))?;
        let terminal = reserve
            .reserve(terminal_bytes)
            .map_err(|_| anyhow::anyhow!("counter terminal reserve refused"))?;
        let keepalive = if geometry.is_legacy() {
            CounterKeepalive::precharge(reserve, retained)?
        } else {
            CounterKeepalive::precharge_with_geometry(reserve, retained, geometry)?
        };
        let scratch = reserve
            .reserve(transient)
            .map_err(|_| anyhow::anyhow!("counter load overlap reservation refused"))?;
        // The caller bounds this parser/loader overlap explicitly. A raw byte
        // length is a necessary input bound, never an exact allocator estimate.
        ensure!(
            transient
                >= object
                    .len()
                    .checked_mul(32)
                    .context("counter parser bound overflow")?,
            "counter parser/loader transient reservation is too small"
        );
        let parsed = aya_obj::Object::parse(object).context("parsing selected counter artifact")?;
        // Parse and validate actual maps/template before common loading can
        // attach lifecycle roots. An emitted token alone grants no shape.
        validate_object_maps(geometry, |name| parsed.maps.get(name))
            .map_err(|_| anyhow::anyhow!("unsupported private counter artifact profile"))?;
        ensure!(
            PROGRAMS
                .iter()
                .all(|name| parsed.programs.contains_key(*name)),
            "selected object lacks the exact private counter bank roots"
        );
        let payload = parsed
            .maps
            .values()
            .try_fold(0usize, |total, map| {
                total.checked_add(configured_payload(map, cpus)?)
            })
            .context("unsupported counter payload shape or checked overflow")?;
        let payload = if geometry.is_legacy() {
            payload
                .checked_add(
                    cpus.checked_mul(24 * BANKS)
                        .context("bank payload overflow")?,
                )
                .context("counter payload overflow")?
        } else {
            payload
        }; // Format2 real banks are precharged by each stage.
        let payload_floor = payload
            .checked_add(
                size_of::<CounterBanks>()
                    + size_of::<CounterKeepalive>()
                    + size_of::<Session>()
                    + 16 * OWNED_ALLOCATION_PADDING,
            )
            .context("counter retained bound overflow")?;
        ensure!(
            envelope.retained_bytes >= payload_floor,
            "counter retained reservation is smaller than configured data capacity"
        );
        let combined_floor = payload_floor
            .checked_sub(size_of::<CounterKeepalive>())
            .and_then(|bytes| bytes.checked_add(CounterKeepalive::allocation_bytes(geometry).ok()?))
            .context("counter map/custody overlap bound overflow")?;
        ensure!(
            retained >= combined_floor,
            "counter retained and metadata reservation cannot cover maps and custody together"
        );
        let descriptors = parsed
            .maps
            .len()
            .checked_add(parsed.programs.len())
            .and_then(|n| n.checked_add(cpus.checked_mul(4)?.checked_add(32)?))
            .context("counter descriptor bound overflow")?;
        ensure!(
            envelope.file_descriptors >= descriptors,
            "counter FD reservation is too small"
        );
        drop(parsed);
        Ok(Self {
            object,
            banks: CounterBanks {
                directory: Arc::new(Mutex::new(BankDirectory {
                    geometry,
                    ..BankDirectory::default()
                })),
                keepalive,
                cpus,
                geometry,
                backend,
                link_staging: Arc::new(AtomicU64::new(0)),
                terminal: Some(terminal),
                detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
            },
            _scratch: scratch,
        })
    }

    pub(super) fn validate_and_load(
        &self,
        ebpf: &mut Ebpf,
        backend: crate::attach::AttachBackend,
    ) -> Result<()> {
        self.banks
            .validate_backend(backend)
            .map_err(|_| anyhow::anyhow!("private counter preparation backend mismatch"))?;
        validate_maps(ebpf, self.banks.geometry)
            .map_err(|failure| anyhow::anyhow!("private counter map refusal: {failure:?}"))?;
        // No caller or lifecycle link exists yet, and all routing maps are
        // required empty. A foreign/stale key never activates staging early.
        for name in ["COUNTER_BANKS", "COUNTER_BANK_META", "COUNTER_BANK_COMMIT"] {
            let empty = match name {
                "COUNTER_BANKS" => {
                    HashOfMaps::<_, u32>::try_from(ebpf.map(name).context("counter outer map")?)?
                        .keys()
                        .next()
                        .is_none()
                }
                "COUNTER_BANK_META" if self.banks.geometry.is_legacy() => {
                    HashMap::<_, u32, BankMetadata>::try_from(
                        ebpf.map(name).context("counter metadata map")?,
                    )?
                    .keys()
                    .next()
                    .is_none()
                }
                "COUNTER_BANK_META" => HashMap::<_, u32, CountsBankRoute>::try_from(
                    ebpf.map(name).context("counter metadata map")?,
                )?
                .keys()
                .next()
                .is_none(),
                _ if self.banks.geometry.is_legacy() => HashMap::<_, u64, BankCommit>::try_from(
                    ebpf.map(name).context("counter commit map")?,
                )?
                .keys()
                .next()
                .is_none(),
                _ => HashMap::<_, u64, CountsBankCommit>::try_from(
                    ebpf.map(name).context("counter commit map")?,
                )?
                .keys()
                .next()
                .is_none(),
            };
            ensure!(empty, "private counter routing maps must begin empty");
        }
        for program in PROGRAMS {
            let root: &mut UProbe = ebpf
                .program_mut(program)
                .context("private counter root")?
                .try_into()?;
            // Counter roots are never dynamic programs, so the dynamic
            // flag is inert here.
            if crate::attach::loads_with_multi_flag(backend, program, false) {
                root.load_multi()
            } else {
                root.load()
            }
            .with_context(|| format!("loading private counter root {program}"))?;
        }
        Ok(())
    }
}

fn map_data(map: &Map, cause: BankShapeCause) -> Result<&MapData, BankRefusal> {
    match map {
        Map::HashOfMaps(data)
        | Map::Array(data)
        | Map::HashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data) => Ok(data),
        _ => Err(BankRefusal::Shape(cause)),
    }
}

fn exact_map(
    ebpf: &Ebpf,
    name: &str,
    kind: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
) -> Result<(), BankRefusal> {
    let cause = profile_map_cause(name);
    let data = map_data(ebpf.map(name).ok_or(BankRefusal::Shape(cause))?, cause)?;
    let actual =
        crate::attach::read_map_metadata(name, data).map_err(|_| BankRefusal::Shape(cause))?;
    crate::attach::compare_map_metadata(
        name,
        actual,
        crate::attach::map_metadata(kind, key, value, entries, flags),
    )
    .map_err(|_| BankRefusal::Shape(cause))
}

fn exact_map_metadata(
    map: &Map,
    kind: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
    cause: BankShapeCause,
) -> Result<(), BankRefusal> {
    let actual = crate::attach::read_map_metadata("retained counter bank", map_data(map, cause)?)
        .map_err(|_| BankRefusal::Native)?;
    crate::attach::compare_map_metadata(
        "retained counter bank",
        actual,
        crate::attach::map_metadata(kind, key, value, entries, flags),
    )
    .map_err(|_| BankRefusal::Shape(cause))
}

fn validate_maps(ebpf: &Ebpf, geometry: BankGeometry) -> Result<(), BankRefusal> {
    validate_maps_for(geometry, |name| {
        let cause = profile_map_cause(name);
        let data = map_data(ebpf.map(name).ok_or(BankRefusal::Shape(cause))?, cause)?;
        crate::attach::read_map_metadata(name, data).map_err(|_| BankRefusal::Shape(cause))
    })
}

#[cfg(test)]
fn validate_maps_with(
    metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
) -> Result<(), BankRefusal> {
    validate_maps_for(BankGeometry::legacy(), metadata)
}

fn profile_maps(
    geometry: BankGeometry,
) -> &'static [(&'static str, crate::attach::ExactMapMetadata)] {
    if geometry.is_legacy() {
        &FORMAT1_MAPS
    } else {
        &FORMAT2_MAPS
    }
}

/// The shape cause for a profile-map check, by map name. The
/// name-parameterized validation funnels (live, binding and object-parse)
/// share these per-map causes; the map identity is the diagnostic payload.
fn profile_map_cause(name: &str) -> BankShapeCause {
    match name {
        "COUNTER_BANKS" => BankShapeCause::BanksOuterShape,
        "COUNTER_BANK_META" => BankShapeCause::MetaShape,
        "COUNTER_BANK_COMMIT" => BankShapeCause::CommitShape,
        "COUNTER_BANK_FAULT" => BankShapeCause::FaultShape,
        "COUNTER_HEALTH" => BankShapeCause::HealthShape,
        "STATS" => BankShapeCause::StatsShape,
        "RV_COUNTS" => BankShapeCause::RvShape,
        "START" => BankShapeCause::StartShape,
        "SLOT_FILE" => BankShapeCause::SlotFileShape,
        _ => BankShapeCause::UnknownMapShape,
    }
}

fn validate_maps_for(
    geometry: BankGeometry,
    mut metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    for &(name, expected) in profile_maps(geometry) {
        crate::attach::compare_map_metadata(name, metadata(name)?, expected)
            .map_err(|_| BankRefusal::Shape(profile_map_cause(name)))?;
    }
    Ok(())
}

const FORMAT1_MAPS: [(&str, crate::attach::ExactMapMetadata); 8] = [
    (
        "COUNTER_BANKS",
        crate::attach::map_metadata(MapType::HashOfMaps, 4, 4, 2, 128),
    ),
    (
        "COUNTER_BANK_META",
        crate::attach::map_metadata(MapType::Hash, 4, 24, 2, 128),
    ),
    (
        "COUNTER_BANK_COMMIT",
        crate::attach::map_metadata(MapType::Hash, 8, 16, 2, 128),
    ),
    (
        "COUNTER_BANK_FAULT",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 1, 0),
    ),
    (
        "COUNTER_HEALTH",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 2, 0),
    ),
    (
        "STATS",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 24, 512, 0),
    ),
    (
        "RV_COUNTS",
        crate::attach::map_metadata(MapType::PerCpuHash, 16, 8, 4096, 0),
    ),
    (
        "START",
        crate::attach::map_metadata(
            MapType::Hash,
            16,
            size_of::<p11scope_ebpf_common::CallStart>() as u32,
            16384,
            0,
        ),
    ),
];

const FORMAT2_MAPS: [(&str, crate::attach::ExactMapMetadata); 9] = [
    (
        "COUNTER_BANKS",
        crate::attach::map_metadata(MapType::HashOfMaps, 4, 4, 16, 128),
    ),
    (
        "COUNTER_BANK_META",
        crate::attach::map_metadata(MapType::Hash, 4, 32, 8192, 128),
    ),
    (
        "COUNTER_BANK_COMMIT",
        crate::attach::map_metadata(MapType::Hash, 8, 16, 8192, 128),
    ),
    (
        "COUNTER_BANK_FAULT",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 1, 0),
    ),
    (
        "COUNTER_HEALTH",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 2, 0),
    ),
    (
        "STATS",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 24, 512, 0),
    ),
    (
        "RV_COUNTS",
        crate::attach::map_metadata(MapType::PerCpuHash, 16, 8, 65536, 0),
    ),
    (
        "START",
        crate::attach::map_metadata(MapType::Hash, 16, 288, 16384, 0),
    ),
    (
        "SLOT_FILE",
        crate::attach::map_metadata(MapType::Array, 4, 4, 8192, 128),
    ),
];

#[cfg(test)]
fn validate_format1_object_maps<'a>(
    map: impl FnMut(&str) -> Option<&'a aya_obj::Map>,
) -> Result<(), BankRefusal> {
    validate_object_maps(BankGeometry::legacy(), map)
}

fn validate_object_maps<'a>(
    geometry: BankGeometry,
    mut map: impl FnMut(&str) -> Option<&'a aya_obj::Map>,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    for &(name, expected) in profile_maps(geometry) {
        let actual = map(name).ok_or(BankRefusal::Shape(profile_map_cause(name)))?;
        if (
            actual.map_type(),
            actual.key_size(),
            actual.value_size(),
            actual.max_entries(),
            actual.map_flags(),
        ) != (
            expected.map_type as u32,
            expected.key_size,
            expected.value_size,
            expected.max_entries,
            expected.flags,
        ) {
            return Err(BankRefusal::Shape(profile_map_cause(name)));
        }
    }
    let inner = map("COUNTER_BANKS")
        .and_then(aya_obj::Map::inner)
        .ok_or(BankRefusal::Shape(BankShapeCause::InnerTemplateMissing))?;
    if (
        inner.map_type(),
        inner.key_size(),
        inner.value_size(),
        inner.max_entries(),
        inner.map_flags(),
    ) != (
        6,
        4,
        geometry.mode().stats_bytes() as u32,
        geometry.cells,
        0,
    ) || inner.inner().is_some()
    {
        return Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape));
    }
    Ok(())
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
    let Some(Map::HashOfMaps(data)) = ebpf.map("COUNTER_BANKS") else {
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
        crate::attach::BPF_MAP_LOOKUP_ELEM,
        &attr,
        size_of::<crate::attach::BpfMapElementAttr>(),
    ) {
        Ok(()) => Ok(Some(value)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(_) => Err(BankRefusal::Quarantined),
    }
}

fn observe_route(
    ebpf: &Ebpf,
    geometry: BankGeometry,
    slot: u32,
    expected: CountsBankRoute,
) -> Result<Option<bool>, BankRefusal> {
    let map = ebpf
        .map("COUNTER_BANK_META")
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

fn observe_native_commit(
    ebpf: &Ebpf,
    geometry: BankGeometry,
    transaction: u64,
    expected: CountsBankCommit,
) -> CommitObservation {
    let Some(map) = ebpf.map("COUNTER_BANK_COMMIT") else {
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
fn counter_scope_admitted(scope: aya::programs::uprobe::UProbeScope) -> bool {
    use aya::programs::uprobe::UProbeScope::{AllProcesses, OneProcess};
    matches!(scope, OneProcess(_) | AllProcesses)
}

fn native_target_gate(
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

struct NativeIo<'a> {
    session: &'a mut Session,
    objects: &'a PinnedObjects,
    custody: &'a mut NativeCustody,
    cpus: usize,
    geometry: BankGeometry,
    reservation: BankReservation,
    last_check: Option<&'static str>,
}

impl NativeIo<'_> {
    /// `validate_targets` with the failing `Topology` gate predicate named.
    /// Non-Topology refusals carry no name.
    fn validate_targets_detailed(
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
            .is_some_and(|banks| banks.validate_backend(self.session.backend).is_ok());
        let scope_admitted = counter_scope_admitted(self.session.uprobe_scope);
        let unchanged_ok = self.objects.check_unchanged() == Ok(true);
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
        if self.session.backend == crate::attach::AttachBackend::Multi {
            check_counter_multi_reservation(
                self.reservation,
                (retained, transient, metadata, fds),
                &slots[fresh.first as usize..fresh.end as usize],
                self.session.links.len(),
                self.session.links.capacity(),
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
        let mut outer: HashOfMaps<_, u32> = HashOfMaps::try_from(
            self.session
                .ebpf
                .map_mut("COUNTER_BANKS")
                .ok_or(BankRefusal::Shape(BankShapeCause::InsertInnerOuterMissing))?,
        )
        .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertInnerOuterView))?;
        let result = outer.insert(
            bank,
            map_data(&held.map, BankShapeCause::InsertInnerHeldVariant)?,
            crate::attach::BPF_NOEXIST,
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
            .map_mut("COUNTER_BANK_META")
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertRouteMetaMissing))?;
        let result = if self.geometry.is_legacy() {
            let mut map: HashMap<_, u32, BankMetadata> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertRouteMetaViewLegacy))?;
            map.insert(slot, legacy_route(slot, route)?, crate::attach::BPF_NOEXIST)
        } else {
            let mut map: HashMap<_, u32, CountsBankRoute> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertRouteMetaViewGrowth))?;
            map.insert(slot, route, crate::attach::BPF_NOEXIST)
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
            || self.objects.check_unchanged() != Ok(true)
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
        if validate_maps(&self.session.ebpf, self.geometry).is_err()
            || self.session.mutation_stopped()
            || self
                .session
                .counter_banks
                .as_ref()
                .is_none_or(|banks| banks.validate_backend(self.session.backend).is_err())
            || !counter_scope_admitted(self.session.uprobe_scope)
            || self.objects.check_unchanged() != Ok(true)
        {
            return CandidateCheck::Contradictory;
        }
        if aya::util::nr_cpus().ok() != Some(self.cpus) {
            return CandidateCheck::Unreadable;
        }
        let fresh = BankExtent {
            first: expected.commit.first,
            end: expected.commit.end,
        };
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
            .map_mut("COUNTER_BANK_COMMIT")
            .ok_or(BankRefusal::Shape(BankShapeCause::InsertCommitMissing))?;
        if self.geometry.is_legacy() {
            let mut map: HashMap<_, u64, BankCommit> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertCommitViewLegacy))?;
            map.insert(
                transaction,
                legacy_commit(commit)?,
                crate::attach::BPF_NOEXIST,
            )
            .map_err(|_| BankRefusal::Commit)
        } else {
            let mut map: HashMap<_, u64, CountsBankCommit> = HashMap::try_from(map)
                .map_err(|_| BankRefusal::Shape(BankShapeCause::InsertCommitViewGrowth))?;
            map.insert(transaction, commit, crate::attach::BPF_NOEXIST)
                .map_err(|_| BankRefusal::Commit)
        }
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
            .map_mut("COUNTER_BANK_META")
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
        let mut outer: HashOfMaps<_, u32> = HashOfMaps::try_from(
            self.session
                .ebpf
                .map_mut("COUNTER_BANKS")
                .ok_or(BankRefusal::Shape(BankShapeCause::RemoveBankOuterMissing))?,
        )
        .map_err(|_| BankRefusal::Shape(BankShapeCause::RemoveBankOuterView))?;
        outer.remove(&bank).map_err(|_| BankRefusal::Ownership)?;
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
            || !self.session.detach_failures.is_empty()
        {
            return Err(BankRefusal::Links);
        }
        Ok(())
    }
}

/// Named refusal for a counter program the kernel verifier rejects
/// as too complex: shared by the start-path mapping and the doctor
/// load preflight so both name one token.
const COUNTER_VERIFIER_BUDGET_REFUSAL: &str = "counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)";

/// Finite refusal for a counter-object preflight load failure: only a
/// genuine program-load E2BIG becomes the old-kernel token; any other
/// failure names its errno class (or a static fallback when no errno is
/// present) so callers treat it as unproven instead of refused. The loader
/// error itself is never rendered: its Display can carry the verifier log.
fn counter_load_refusal(error: &anyhow::Error) -> String {
    // The token needs a genuine BPF_PROG_LOAD E2BIG, as
    // `map_counter_verifier_budget_refusal` checks: a map-create E2BIG or a
    // bare io E2BIG is unproven and keeps its own error.
    let budget = error.chain().any(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .is_some_and(|program| {
                matches!(
                    program,
                    aya::programs::ProgramError::LoadError { io_error, .. }
                    if crate::attach::is_verifier_budget_errno(io_error.raw_os_error())
                )
            })
    });
    if budget {
        return COUNTER_VERIFIER_BUDGET_REFUSAL.to_string();
    }
    let io_error = error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .last();
    match io_error {
        Some(io) => format!("counter object load failed ({io})"),
        None => "counter object load failed before the verifier ran".to_string(),
    }
}

/// Doctor load preflight for one counter object: runs the production
/// preparation for the mode (spec envelope, kernel gates, object load,
/// program loads) and releases it without attaching anything, so the
/// doctor counter line reports the kernel verifier's real verdict.
/// Named counter refusals from the gates are real verdicts; only the
/// verifier's own E2BIG from the load proves a load refusal, and any
/// other failure is unproven. Map creation alone would prove nothing:
/// aya loads programs explicitly after the object loads.
pub(crate) fn counter_object_preflight(mode: CounterMode) -> Result<(), String> {
    // A doctor-owned pool funds preparation exactly like the capture
    // pool; the pool charges without allocating.
    let pool = SemanticResourcePool::with_limit(1024 * 1024 * 1024);
    let cpus = aya::util::nr_cpus()
        .map_err(|(_, error)| format!("counter object load failed ({error})"))?;
    let spec = CounterSpec::for_production(mode, cpus, pool.reserver())
        .map_err(|refusal| format!("counter object load failed ({refusal:?})"))?;
    // System-like backend selection (the primary counter path), the
    // same functional probe production uses.
    let backend = crate::attach::select_session_backend(
        crate::attach::BackendSelection::Auto,
        false,
        crate::attach::multi_functional_probe,
        crate::attach::kernel_multi_pid_filter,
    )
    .map_err(|error| counter_load_refusal(&error))?
    .backend;
    let prepared = spec.prepare(backend).map_err(|error| {
        let text = format!("{error:#}");
        if text.starts_with("counter-mode-") || text.starts_with("counter-memory-limit") {
            text.lines().next().unwrap_or(&text).to_string()
        } else {
            counter_load_refusal(&error)
        }
    })?;
    let scope = Scope::Pid(std::process::id());
    crate::attach::Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Counter(mode),
        None,
        None,
        None,
        backend,
        None,
        Some(prepared),
        None,
        false,
        // Counter objects carry no count-only switch.
        false,
        // Counter objects keep their own fixed STATS: no resize.
        None,
    )
    .map(|_| ())
    .map_err(|error| counter_load_refusal(&error))
}

/// Whether the error chain already carries a named `counter-mode-*`
/// refusal (the old-kernel token, the build token, or a mapped
/// verifier-budget refusal). Any chain link counts: intermediate
/// context may wrap the token without renaming it.
fn is_counter_mode_refusal(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.to_string().starts_with("counter-mode-"))
}

/// Production counter-start error mapping for `start_on_backend`: a
/// verifier-budget E2BIG becomes the named old-kernel token, and any
/// `counter-mode-*` refusal returns without the generic environment
/// hint (the token already names the cause; a CAP_BPF/kernel-floor
/// hint would mislead a root user on a supported kernel). Every
/// other error keeps the generic hint through the shared wrapper.
pub(super) fn map_counter_start_error(error: anyhow::Error) -> anyhow::Error {
    let mapped = map_counter_verifier_budget_refusal(error);
    if is_counter_mode_refusal(&mapped) {
        mapped
    } else {
        crate::attach::unsupported_environment_context(mapped)
    }
}

/// Maps a kernel verifier-budget rejection during counter preparation to
/// the named counter-mode refusal. Only a genuine BPF_PROG_LOAD E2BIG (the
/// program is too complex for this kernel's verifier) is rewritten, with a
/// finite reason that never embeds the raw verifier log; every other error
/// passes through unchanged. Detection downcasts to a genuine program-load
/// refusal, as `is_verifier_budget_refusal` does: any other E2BIG in the
/// chain (a map-create E2BIG, a bare io error) keeps its own error.
fn map_counter_verifier_budget_refusal(error: anyhow::Error) -> anyhow::Error {
    let budget = error.chain().any(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .is_some_and(|program| {
                matches!(
                    program,
                    aya::programs::ProgramError::LoadError { io_error, .. }
                    if crate::attach::is_verifier_budget_errno(io_error.raw_os_error())
                )
            })
    });
    if budget {
        anyhow::anyhow!("{COUNTER_VERIFIER_BUDGET_REFUSAL}")
    } else {
        error
    }
}

/// Resource name for the counter endpoint ceiling `BudgetExhausted`
/// refusal: growth past the ceiling refuses with the requested and
/// ceiling counts. The Engine growth refusal text renders this resource
/// in plain words.
pub(crate) const COUNTER_ENDPOINT_CEILING_RESOURCE: &str = "counter endpoints";

/// Over-ceiling refusal for counter growth: when the candidate plan holds
/// more slots than the endpoint budget or the bank geometry allows, the
/// budget refuses with the requested and ceiling counts. Returns `None`
/// when the plan fits, so callers build extents only for in-budget plans.
/// The predicate matches validate_plan_detailed's budget arm (over iff
/// longer than the smaller of the budget and geometry limits); only the
/// refusal value carries the counts.
fn counter_growth_ceiling_refusal(
    slots: usize,
    budget: crate::capacity::CounterBudget,
    geometry: BankGeometry,
) -> Option<BankRefusal> {
    let Ok(needed) = u64::try_from(slots) else {
        return Some(BankRefusal::Budget);
    };
    let ceiling = budget.endpoint_limit().min(u64::from(geometry.limit()));
    if needed > ceiling {
        Some(BankRefusal::BudgetExhausted {
            resource: COUNTER_ENDPOINT_CEILING_RESOURCE,
            needed,
            available: ceiling,
        })
    } else {
        None
    }
}

impl Session {
    /// A new private Session only, with its backend fixed before root loading.
    pub(crate) fn prepare_counter_banks_with_backend(
        scope: &Scope,
        object: &[u8],
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
        backend: crate::attach::AttachBackend,
    ) -> Result<Self> {
        match backend {
            crate::attach::AttachBackend::Singles => {
                Self::prepare_counter_banks(scope, object, reservation, reserve)
            }
            crate::attach::AttachBackend::Multi => {
                ensure!(
                    matches!(scope, Scope::Pid(pid) if *pid != 0),
                    "private bank proof requires one PID scope"
                );
                let preparation =
                    CounterPreparation::new_with_backend(object, reservation, reserve, backend)?;
                let selected = crate::attach::select_session_backend(
                    crate::attach::BackendSelection::Multi,
                    true,
                    crate::attach::multi_functional_probe,
                    crate::attach::kernel_multi_pid_filter,
                )?;
                preparation
                    .banks
                    .validate_backend(selected.backend)
                    .map_err(|_| anyhow::anyhow!("private counter preparation backend mismatch"))?;
                let counter_mode = preparation.banks.geometry_mode();
                let (mut session, prepared_instance) = Self::prepare_inner_unlinked_with_object(
                    scope,
                    CapturePolicy::Counter(counter_mode),
                    None,
                    None,
                    None,
                    backend,
                    None,
                    Some(preparation),
                    None,
                    false,
                    // Counter objects carry no count-only switch.
                    false,
                    // Counter objects keep their own fixed STATS: no resize.
                    None,
                )
                .map_err(map_counter_verifier_budget_refusal)?;
                let banks = session
                    .counter_banks
                    .as_ref()
                    .context("private counter owner")?;
                banks
                    .validate_unlinked_backend(session.backend, &session.links)
                    .map_err(|_| {
                        anyhow::anyhow!("private counter backend or active registry mismatch")
                    })?;
                session.selection = crate::attach::BackendSelection::Multi;
                *session.links = crate::attach::activate_after_preparation_with(Ok(()), || {
                    crate::attach::attach_lifecycle_with(
                        &mut session.ebpf,
                        Self::attach_lifecycle_program,
                        |ebpf, _, link| crate::attach::detach_registered_link(ebpf, link),
                    )
                })?;
                session.instance = crate::attach::InstanceTracking::start(
                    &mut session.ebpf,
                    &session.image_coverage,
                    prepared_instance,
                );
                Ok(session)
            }
        }
    }

    /// Private, explicit proof constructor; no Engine/run/selector calls it.
    pub(crate) fn prepare_counter_banks(
        scope: &Scope,
        object: &[u8],
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self> {
        ensure!(
            matches!(scope, Scope::Pid(pid) if *pid != 0),
            "private bank proof requires one PID scope"
        );
        let preparation = CounterPreparation::new(object, reservation, reserve)?;
        let counter_mode = preparation.banks.geometry_mode();
        let (mut session, prepared_instance) = Self::prepare_inner_unlinked_with_object(
            scope,
            CapturePolicy::Counter(counter_mode),
            None,
            None,
            None,
            crate::attach::AttachBackend::Singles,
            None,
            Some(preparation),
            None,
            false,
            // Counter objects carry no count-only switch.
            false,
            // Counter objects keep their own fixed STATS: no resize.
            None,
        )
        .map_err(map_counter_verifier_budget_refusal)?;
        // The keepalive is already in Session before the first real producer.
        *session.links = crate::attach::activate_after_preparation_with(Ok(()), || {
            crate::attach::attach_lifecycle_with(
                &mut session.ebpf,
                Self::attach_lifecycle_program,
                |ebpf, _, link| crate::attach::detach_registered_link(ebpf, link),
            )
        })?;
        session.instance = crate::attach::InstanceTracking::start(
            &mut session.ebpf,
            &session.image_coverage,
            prepared_instance,
        );
        Ok(session)
    }

    /// Check name for the last staging call when it refused a bare
    /// `Topology`, `None` otherwise. Lets an Engine counter start say which
    /// check failed; refusal values are unchanged.
    pub(crate) fn last_counter_stage_check(&self) -> Option<&'static str> {
        self.last_counter_stage_check
    }

    pub(crate) fn stage_counter_banks(
        &mut self,
        plan: &mut AttachPlan,
        objects: &PinnedObjects,
        reservation: BankReservation,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        self.last_counter_stage_check = None;
        let Some(banks) = &self.counter_banks else {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedWithoutBanks,
            ));
        };
        let directory = Arc::clone(&banks.directory);
        let keepalive = Arc::clone(&banks.keepalive);
        let cpus = banks.cpus;
        let geometry = banks.geometry;
        let Ok(mut directory) = directory.lock() else {
            return BankPublication::Refused(BankRefusal::Quarantined);
        };
        if directory.geometry != geometry {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedGeometryChanged,
            ));
        }
        let Ok(mut custody) = keepalive.custody.lock() else {
            return BankPublication::Refused(BankRefusal::Quarantined);
        };
        let mut native = NativeIo {
            session: self,
            objects,
            custody: &mut custody,
            cpus,
            geometry,
            reservation,
            last_check: None,
        };
        let (publication, check) =
            directory.stage_with_detailed(&mut native, plan, reservation, reserve);
        self.last_counter_stage_check = check;
        publication
    }

    /// Engine-driven growth staging: size this extent's envelope from live
    /// directory, custody and link state (both new-bank counts, provider
    /// copies, Multi link facts) and publish through the standard
    /// transaction. Appends only; refusals leave the published prefix
    /// intact.
    pub(crate) fn stage_counter_growth(
        &mut self,
        plan: &mut AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        self.last_counter_stage_check = None;
        let Some(banks) = self.counter_banks.as_ref() else {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedWithoutBanks,
            ));
        };
        let geometry = banks.geometry;
        let cpus = banks.cpus;
        // Lock order matches stage_with (directory, then custody); both are
        // released before the delegation below re-acquires them.
        let directory = match banks.directory.lock() {
            Ok(directory) => directory,
            Err(_) => return BankPublication::Refused(BankRefusal::Quarantined),
        };
        if directory.geometry != geometry {
            return BankPublication::Refused(BankRefusal::Shape(
                BankShapeCause::StagedGeometryChanged,
            ));
        };
        // Rebuilt candidate plans start unconsumed; restore the staged
        // prefix from the directory high-water before consuming the tail.
        if plan.counter_consumed_end() == 0 {
            let high_water = directory.allocated_high_water();
            if high_water != 0 && plan.adopt_counter_consumed(high_water as u32).is_err() {
                drop(directory);
                self.last_counter_stage_check = Some(COUNTER_CHECK_ADOPT);
                return BankPublication::Refused(BankRefusal::Topology);
            }
        }
        let first = directory.allocated_high_water();
        let end = plan.slots.len();
        if first == end {
            return BankPublication::Refused(BankRefusal::Allocated);
        }
        // The plan budget precedes the extent shape: growth past the
        // endpoint ceiling refuses with the budget (carrying the
        // requested and ceiling counts) instead of a shape error, so the
        // refusal names the honest cause. ExtentBounds stays for
        // genuinely misshapen extents within the ceiling.
        let crate::plan::AdmissionPolicy::Counters(budget) = plan.admission_policy() else {
            drop(directory);
            return BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanNotCounters));
        };
        if let Some(refusal) = counter_growth_ceiling_refusal(plan.slots.len(), budget, geometry) {
            drop(directory);
            return BankPublication::Refused(refusal);
        }
        let extent = match BankExtent::checked(first as u32, end as u32, geometry.limit()) {
            Ok(extent) => extent,
            Err(reason) => return BankPublication::Refused(reason),
        };
        let old_capacity = directory.positions.capacity();
        let directory_new_banks = (0..geometry.banks as usize)
            .filter(|&bank| {
                directory.bank_ids.get(bank).copied().flatten().is_none()
                    && bank >= (extent.first / geometry.cells) as usize
                    && bank <= ((extent.end - 1) / geometry.cells) as usize
            })
            .count();
        let custody = match banks.keepalive.custody.lock() {
            Ok(custody) => custody,
            Err(_) => return BankPublication::Refused(BankRefusal::Quarantined),
        };
        let custody_new_banks = (extent.first / geometry.cells..=(extent.end - 1) / geometry.cells)
            .filter(|&bank| custody.banks[bank as usize].is_none())
            .count();
        let new_banks = directory_new_banks.max(custody_new_banks);
        let provider_copies = plan.slots[extent.first as usize..extent.end as usize]
            .iter()
            .try_fold(0usize, |bytes, slot| {
                if self.has_slot_link(slot.index)
                    || custody
                        .providers
                        .get(slot.index as usize)
                        .is_none_or(Option::is_some)
                {
                    return None;
                }
                bytes.checked_add(
                    objects
                        .retained_target_copy_allocation_charge(slot.object)?
                        .checked_mul(4)?,
                )
            });
        let Some(provider_copies) = provider_copies else {
            return BankPublication::Refused(BankRefusal::Budget);
        };
        let multi_links = (self.backend == crate::attach::AttachBackend::Multi)
            .then(|| (self.links.len(), self.links.capacity()));
        drop(custody);
        drop(directory);
        let reservation = match estimate_counter_stage_reservation(
            geometry.mode(),
            geometry.banks,
            geometry.cells,
            &plan.slots,
            extent.first,
            extent.end,
            old_capacity,
            cpus,
            new_banks,
            provider_copies,
            multi_links,
        ) {
            Ok(reservation) => reservation,
            Err(reason) => {
                // Only the zero-CPU arm yields Topology; Shape and Budget
                // refusals already name themselves.
                if reason == BankRefusal::Topology {
                    self.last_counter_stage_check = Some(COUNTER_CHECK_SIZING_CPUS);
                }
                return BankPublication::Refused(reason);
            }
        };
        self.stage_counter_banks(plan, objects, reservation, reserve)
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

struct LinkStage(Arc<AtomicU64>);
impl Drop for LinkStage {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

pub(super) fn retain_link(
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
struct CounterReaderProfile {
    cpus: usize,
    geometry: BankGeometry,
}

impl CounterReaderProfile {
    fn mode(&self) -> CounterMode {
        self.geometry.mode()
    }
    fn logical_slots(&self) -> usize {
        self.geometry.logical_slots()
    }
    fn rv_keys(&self) -> usize {
        self.geometry.rv_keys()
    }
    fn start_rows(&self) -> u32 {
        16384
    }
    fn possible_cpus(&self) -> usize {
        self.cpus
    }
}

fn reader_profile_with(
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
    session: &'s Session,
    profile: CounterReaderProfile,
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
struct PublishedRow {
    index: u32,
    key: AttachKey,
    route: CountsBankRoute,
}

/// Charged read-only Directory selection. This grants neither native-map
/// health nor capture authority; the native view must verify both scrapes.
pub(crate) struct CounterPublishedSnapshot {
    profile: CounterReaderProfile,
    high_water: usize,
    budget: crate::capacity::CounterBudget,
    rows: Vec<PublishedRow>,
    indices: Vec<u32>,
    selected: Vec<u8>,
    physical_prefix: Vec<AttachKey>,
    keepalive: Arc<CounterKeepalive>,
    _storage: ResourceLease,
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

    fn validate_binding(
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
    fn published_snapshot(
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
    banks: [Option<Arc<BankHandle>>; GROWTH_BANKS],
    snapshot: CounterPublishedSnapshot,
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

// ---- selected-detail toggle (A2.8, R5) ----

/// Why a selected-detail window refused to open against a broad counter
/// Session (parent contracts §2 toggle refusal row). Every refusal
/// precedes any child native work: a refused open attaches no links and
/// charges nothing, and broad keeps counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DetailToggleRefusal {
    /// The broad Session carries no counter banks.
    BroadNotCounter,
    /// The broad Session is stopping or detached.
    BroadStopping,
    /// The child spec is not a Detailed child: no endpoints or more
    /// than [`MAX_SLOTS`].
    ChildShape,
    /// The selection is not a published broad row (out of range,
    /// pending, retired, or no longer naming its published key).
    NotPublished,
    /// The child names another kernel file than the broad retained
    /// provider, does not cover the selected endpoint, or names ids
    /// unresolvable in the given store.
    Foreign,
    /// The retained provider changed under the pin (broad or child side).
    Changed,
    /// Broad is quarantined (flag or poisoned locks).
    Quarantined,
    /// The child start charge was refused (bytes or FD headroom).
    Budget,
}

/// How a closed window's broad identity drifted from its open mark. Close
/// always delivers the lineage; the drift names the first mismatch in
/// generation/indices/bank-ids/transaction order, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DetailToggleDrift {
    Generation {
        before: NonZeroU64,
        after: NonZeroU64,
    },
    Indices {
        before: Vec<u32>,
        after: Vec<u32>,
    },
    BankIds {
        bank: u32,
        before: Option<u32>,
        after: Option<u32>,
    },
    Transaction {
        before: Option<NonZeroU64>,
        after: Option<NonZeroU64>,
    },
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
const DETAIL_CHILD_CONTROL_BYTES: usize = 64 * 1024;
/// Worst-case link FDs per child endpoint: entry+return. Singles attaches
/// exactly this; Multi attaches fewer (shared multi links), so the
/// envelope covers both backends.
const DETAIL_CHILD_LINK_FDS_PER_ENDPOINT: usize = 2;
/// Map/pin/pidfd FD slack inside the child envelope: the Detailed map set,
/// provider pins, pidfds and headroom. An admission envelope.
const DETAIL_CHILD_FD_SLACK: usize = 64;
/// Provider-copy overlap multiplier, mirroring growth staging's per-slot
/// retained-copy charge (old+new overlap in native validation).
const DETAIL_CHILD_COPY_OVERLAP: usize = 4;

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

impl FdSnapshot {
    #[cfg(test)]
    fn scripted(soft: u64, observed: u64) -> Self {
        Self {
            soft_limit: FdLimit::Finite(soft),
            observed_open: observed,
        }
    }

    #[cfg(test)]
    fn scripted_unlimited(observed: u64) -> Self {
        Self {
            soft_limit: FdLimit::Unlimited,
            observed_open: observed,
        }
    }
}

/// Admit the child start FDs against one snapshot: exact headroom passes,
/// a short soft limit and unreadable state refuse with Budget.
fn admit_detail_child_fds(
    file_descriptors: usize,
    read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>,
) -> Result<(), DetailToggleRefusal> {
    check_fd_headroom_with(file_descriptors, read).map_err(|_| DetailToggleRefusal::Budget)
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
    live: Arc<AtomicUsize>,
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
    before: BroadReadMark,
    selected: u32,
    physical: AttachKey,
    child_keys: Vec<AttachKey>,
    child_targets: Vec<(PinnedObjectId, RetainedInventoryTarget)>,
    broad: RetainedInventoryTarget,
    admission: Option<AdmissionGuard>,
    _charge: ResourceLease,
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

/// Whether two retained targets name the same kernel file (an fstat
/// pair on the two fds), whatever their pins or digests say. An
/// in-place rewrite keeps the kernel file; anything else does not.
/// Unreadable state refuses fail-closed.
fn retained_same_kernel_file(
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
    before: BroadReadMark,
    selected: u32,
    physical: AttachKey,
    detail_generation: u64,
    child_keys: Vec<AttachKey>,
    child_targets: Vec<(PinnedObjectId, RetainedInventoryTarget)>,
    broad: RetainedInventoryTarget,
    admission: Option<AdmissionGuard>,
    _charge: ResourceLease,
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

#[cfg(test)]
pub(crate) mod tests;
