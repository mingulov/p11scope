//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks.rs

use super::*;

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
    pub(super) fn charges(self) -> Result<(usize, usize), BankRefusal> {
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

/// Per-capture kernel map memory cap, default 256 MiB. It covers the fixed
/// precharge (RV keys, START, STATS) plus every bank. This is kernel map
/// bytes, not RSS. No CLI override in v0.5.0.
pub(crate) const COUNTER_MAP_MEMORY_LIMIT: usize = 256 * 1024 * 1024;

/// Shared return-value key pool for counter reads: every growth geometry
/// publishes at most this many RV keys. Read limits pin here.
pub(crate) const COUNTER_RV_KEY_POOL: usize = 65536;

/// Proven production retained base: the growth-cell stage base every
/// qualified capture staged under. Large hosts resume above it from
/// the table-derived floor below, never below it and never by raising
/// this constant; the memory-cap preflight still gates impossible
/// hosts first.
pub(crate) const COUNTER_PRODUCTION_RETAINED_BASE: usize = 128 * 1024 * 1024;

/// Table-derived retained floor for the validated counter object at
/// this CPU count: the configured payload of its maps (legacy adds
/// the bank payload growth precharges per stage instead) plus the
/// retained custody structs. Preparation enforces this floor and
/// production sizes its envelope from it, so both sides run one
/// formula. `None` on shape mismatch or checked overflow.
pub(super) fn counter_prepare_retained_floor(
    parsed: &aya_obj::Object,
    geometry: BankGeometry,
    cpus: usize,
) -> Option<usize> {
    let payload = parsed.maps.values().try_fold(0usize, |total, map| {
        total.checked_add(configured_payload(map, cpus)?)
    })?;
    let payload = if geometry.is_legacy() {
        payload.checked_add(cpus.checked_mul(24 * BANKS)?)?
    } else {
        payload
    };
    payload.checked_add(
        size_of::<CounterBanks>()
            + size_of::<CounterKeepalive>()
            + size_of::<crate::attach::Session>()
            + 16 * OWNED_ALLOCATION_PADDING,
    )
}

/// Fixed kernel map bytes: RV_COUNTS plus START plus STATS plus the
/// three nesting maps (SLOT_OBJECT, NEST, INTERNAL), with P possible
/// CPUs. RV is a preallocated PERCPU_HASH charged like `configured_payload`
/// for type 5 (key plus aligned value times P, times entries); START is a
/// plain HASH like type 1; STATS is a PERCPU_ARRAY like type 6;
/// SLOT_OBJECT is an ARRAY like type 2 with the bank-flavor 8192 slots;
/// NEST is a plain HASH like type 1, fixed 4096 rows, never resized;
/// INTERNAL is a PERCPU_ARRAY like type 6 with the bank-flavor 8192
/// slots. The aggregate template stays 24 bytes in every mode; only
/// bank cells vary. Growth constants dominate legacy (RV 4096), which
/// never occurs in production.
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
    let slot_object = 4usize
        .checked_add(4)
        .and_then(|per| per.checked_mul(8192))
        .ok_or(BankRefusal::Budget)?;
    // NEST: u64 thread key plus the whole `NestState` value per row,
    // derived from the shared type so a layout change moves the charge.
    let nest = 8usize
        .checked_add(core::mem::size_of::<p11scope_ebpf_common::nest::NestState>())
        .and_then(|per| per.checked_mul(p11scope_ebpf_common::nest::NEST_ENTRIES as usize))
        .ok_or(BankRefusal::Budget)?;
    let internal = 4usize
        .checked_add(8usize.checked_mul(cpus).ok_or(BankRefusal::Budget)?)
        .and_then(|per| per.checked_mul(8192))
        .ok_or(BankRefusal::Budget)?;
    rv.checked_add(start)
        .and_then(|total| total.checked_add(stats))
        .and_then(|total| total.checked_add(slot_object))
        .and_then(|total| total.checked_add(nest))
        .and_then(|total| total.checked_add(internal))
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

pub(super) fn check_counter_map_memory_for_geometry(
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
/// most two leaves per endpoint, `src/attach/counter_banks/budgets.rs:447`): at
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
pub(super) struct BankModeArtifact {
    pub(super) token: &'static str,
    pub(super) object: &'static str,
    pub(super) value_bytes: u32,
    pub(super) configuration: u64,
}

#[cfg(test)]
pub(super) const BANK_MODE_ARTIFACTS: [BankModeArtifact; 3] = [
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
pub(super) fn bank_mode_artifact(token: &str) -> Result<BankModeArtifact, BankRefusal> {
    BANK_MODE_ARTIFACTS
        .iter()
        .find(|artifact| artifact.token == token)
        .copied()
        .ok_or(BankRefusal::Shape(BankShapeCause::TestArtifactUnknown))
}

/// Finite site names for bare `Topology` staging refusals. The refusal VALUE
/// stays a bare `BankRefusal` (every existing match keeps working); the name
/// travels alongside through the `_detailed` staging twins into the Session's
/// last-check slot, so an Engine counter start can say WHICH check failed
/// instead of reporting a bare `Topology`. Non-Topology refusals already
/// name themselves (`Shape` causes, `BudgetExhausted` resources) and carry
/// no check name.
pub(super) const COUNTER_CHECK_PLAN_BUDGET: &str =
    "counter plan budget differs from the staged budget";
pub(super) const COUNTER_CHECK_PLAN_CONSUMED: &str =
    "counter plan consumed prefix differs from the staged length";
pub(super) const COUNTER_CHECK_PLAN_SHORTER: &str =
    "counter plan is shorter than the staged prefix";
pub(super) const COUNTER_CHECK_PLAN_INDEX: &str = "counter plan slot indices are not dense";
pub(super) const COUNTER_CHECK_PLAN_INACTIVE: &str = "counter plan has inactive fresh slots";
pub(super) const COUNTER_CHECK_PLAN_KEY: &str = "counter plan slot differs from the staged key";
pub(super) const COUNTER_CHECK_DUPLICATE: &str = "counter plan has duplicate physical endpoints";
pub(super) const COUNTER_CHECK_ADOPT: &str = "counter plan cannot adopt the staged prefix";
pub(super) const COUNTER_CHECK_SIZING_CPUS: &str = "counter stage sizing saw zero CPUs";
pub(super) const COUNTER_CHECK_SESSION_STOPPED: &str = "counter session is stopping or detached";
pub(super) const COUNTER_CHECK_BACKEND: &str =
    "counter banks backend differs from the session backend";
pub(super) const COUNTER_CHECK_SCOPE: &str =
    "counter session scope is not one process or all processes";
pub(super) const COUNTER_CHECK_UNCHANGED: &str = "counter pinned provider changed";
pub(super) const COUNTER_CHECK_CPUS: &str = "counter CPU count changed since preparation";
pub(super) const COUNTER_CHECK_CONSUME_POLICY: &str = "counter extent plan is not a counter plan";
pub(super) const COUNTER_CHECK_CONSUME_EXTENT: &str =
    "counter extent does not cover the fresh tail";
pub(super) const COUNTER_CHECK_CONSUME_FRONTIER: &str = "counter extent frontier moved";
pub(super) const COUNTER_CHECK_CONSUME_TOPOLOGY: &str =
    "counter extent has inactive or misindexed slots";

/// Names a history-consumption refusal. Unreachable after `validate_plan`
/// passes (it proves the same policy, extent, frontier and activity facts),
/// so this only labels defense-in-depth.
pub(super) fn consume_check_name(error: crate::plan::CounterHistoryError) -> &'static str {
    match error {
        crate::plan::CounterHistoryError::Policy => COUNTER_CHECK_CONSUME_POLICY,
        crate::plan::CounterHistoryError::Extent => COUNTER_CHECK_CONSUME_EXTENT,
        crate::plan::CounterHistoryError::Frontier => COUNTER_CHECK_CONSUME_FRONTIER,
        crate::plan::CounterHistoryError::Topology => COUNTER_CHECK_CONSUME_TOPOLOGY,
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CommitAck {
    Absent,
    Present(BankCommit),
    Unreadable,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum FdLimit {
    Finite(u64),
    Unlimited,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct FdSnapshot {
    pub(super) soft_limit: FdLimit,
    pub(super) observed_open: u64,
}

pub(super) fn check_fd_headroom_with(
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

pub(super) fn read_fd_snapshot() -> Result<FdSnapshot, BankRefusal> {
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
pub(super) fn stage_requirements(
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

pub(super) fn counter_allocation_bytes<T>(items: usize) -> Option<usize> {
    if items == 0 {
        Some(0)
    } else {
        items
            .checked_mul(size_of::<T>())?
            .checked_add(OWNED_ALLOCATION_PADDING)
    }
}

pub(super) fn counter_vec_peak_bytes<T>(items: usize) -> Option<usize> {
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

pub(super) fn counter_tree_bytes<K, V>(items: usize) -> Option<usize> {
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
pub(super) fn counter_multi_requirements(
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
            counter_vec_peak_bytes::<scopekit_uprobe_multi::RefusedSite>(leaves)?,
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

pub(super) fn check_counter_multi_reservation(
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

impl FdSnapshot {
    #[cfg(test)]
    pub(super) fn scripted(soft: u64, observed: u64) -> Self {
        Self {
            soft_limit: FdLimit::Finite(soft),
            observed_open: observed,
        }
    }

    #[cfg(test)]
    pub(super) fn scripted_unlimited(observed: u64) -> Self {
        Self {
            soft_limit: FdLimit::Unlimited,
            observed_open: observed,
        }
    }
}

/// Admit the child start FDs against one snapshot: exact headroom passes,
/// a short soft limit and unreadable state refuse with Budget.
pub(super) fn admit_detail_child_fds(
    file_descriptors: usize,
    read: impl FnOnce() -> Result<FdSnapshot, BankRefusal>,
) -> Result<(), DetailToggleRefusal> {
    check_fd_headroom_with(file_descriptors, read).map_err(|_| DetailToggleRefusal::Budget)
}

#[cfg(test)]
mod tests {
    use super::CounterMode;
    use std::collections::BTreeSet;

    /// Anti-drift: every map in the compiled counter object must be
    /// classified below. FIXED maps are charged by
    /// `counter_fixed_map_bytes` (summed against the object by
    /// `counter_fixed_map_bytes_match_configured_payload`); BANK maps
    /// are the bank subsystem (outer, META/COMMIT/FAULT/HEALTH,
    /// SLOT_FILE); METADATA maps are the shared session maps covered
    /// by the flat 32 MiB metadata allowance, constant across bank
    /// counts. A newly added map fails both directions here until it
    /// is classified AND charged in the matching function.
    #[test]
    fn counter_object_maps_are_all_charged() {
        if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
            return;
        }
        const FIXED: &[&str] = &[
            "RV_COUNTS",
            "START",
            "STATS",
            "SLOT_OBJECT",
            "NEST",
            "INTERNAL",
        ];
        const BANK: &[&str] = &[
            "COUNTER_BANKS",
            "COUNTER_BANK_META",
            "COUNTER_BANK_COMMIT",
            "COUNTER_BANK_FAULT",
            "COUNTER_HEALTH",
            "SLOT_FILE",
        ];
        const METADATA: &[&str] = &[
            "ASYNC_FUNCTIONS",
            "CGROUP_FILTER",
            "CONFIG",
            "COOKIE_CTL",
            "COUNTERS",
            "DESCRIPTORS",
            "DISCOVERY",
            "DISCOVERY_STATE",
            "EVENTS",
            "EVIDENCE",
            "G_EPOCH",
            "IMAGE_CONTINUITY",
            "IMAGE_QUERY_CTL",
            "IMAGE_QUERY_REQUESTS",
            "IMAGE_TGID_INDEX",
            "INSTANCE_CALIB",
            "INSTANCE_COUNT",
            "INSTANCE_GEN",
            "INSTANCE_START",
            "MECH_SHAPE",
            "OBJECT_DESCRIPTORS",
            "OBJECT_START",
            "OBJECT_ZERO",
            "OWNER_CTL",
            "PAUSE_PIDS",
            "PID_FILTER",
            "PROC_EPOCH",
            "PRODUCED",
            "ROOT_AFFILIATION",
            "ROOT_CTL",
            "SELECTED_BCTL",
            "SELECTED_DETAIL",
            "SELECTED_DSTATE",
            "STACK_GUARD",
            "STOP_GATE",
            "TAIL_CALLS",
            "TASK_COOKIE",
            "THREAD_OWNER",
            "WATCHED_FILES",
        ];
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            let embedded = super::super::counter_object_for_mode(mode);
            let object = aya_obj::Object::parse(embedded).unwrap();
            let mut unclassified: BTreeSet<&str> = BTreeSet::new();
            for name in object.maps.keys() {
                let name = name.as_str();
                if !FIXED.contains(&name) && !BANK.contains(&name) && !METADATA.contains(&name) {
                    unclassified.insert(name);
                }
            }
            assert!(
                unclassified.is_empty(),
                "{mode:?}: unclassified maps in the counter object: {unclassified:?}"
            );
            for name in FIXED.iter().chain(BANK.iter()).chain(METADATA.iter()) {
                assert!(
                    object.maps.contains_key(*name),
                    "{mode:?}: classified map {name} absent from the counter object"
                );
            }
        }
    }
}
