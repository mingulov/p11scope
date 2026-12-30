//! SPDX-License-Identifier: GPL-2.0-only
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! p11scope BPF programs. A lightweight or template-aware entry program
//! plus one return program serve every attach point. The attach cookie
//! carries the slot and descriptor indices, so 68+ probes share a small fixed program set
//! rather than per-function copies. Cookies need kernel >= 5.15.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

#[cfg(all(
    p11scope_birth_marker,
    any(feature = "inventory-only", feature = "counter-broad")
))]
compile_error!("birth markers require a Detailed non-bank object");

#[cfg(all(feature = "inventory-only", feature = "unsafe-unvalidated-metadata"))]
compile_error!("inventory-only cannot be combined with unsafe-unvalidated-metadata");

#[cfg(any(
    all(feature = "counter-counts", feature = "counter-timestamps"),
    all(feature = "counter-counts", feature = "counter-latency"),
    all(feature = "counter-timestamps", feature = "counter-latency"),
    all(
        feature = "counter-broad",
        not(any(
            feature = "counter-counts",
            feature = "counter-timestamps",
            feature = "counter-latency"
        ))
    )
))]
compile_error!("exactly one counter measurement flavor is required");

#[cfg(all(
    feature = "counter-broad",
    any(
        feature = "inventory-only",
        feature = "wide-detailed-2112",
        feature = "unsafe-unvalidated-metadata",
        feature = "stub-object-attributes",
        feature = "small-ring",
        feature = "small-state-maps",
        feature = "small-discovery-ring"
    )
))]
compile_error!("private counter artifacts require default FULL capacities");

#[cfg(p11scope_journal_roots)]
mod journal_roots;

#[cfg(feature = "inventory-only")]
mod inventory;
#[cfg(feature = "inventory-callers")]
mod inventory_callers;
// Keymeta Task 7 (spec §17.4): the inventory info pair rides the
// FULL inventory flavors; the P0 inventory flavor omits it (exact
// 12-program list), so P0 acquires no info bytes.
#[cfg(all(feature = "inventory-only", not(feature = "stub-object-attributes")))]
mod inventory_info;

use aya_ebpf::bindings::{BPF_F_MMAPABLE, BPF_F_RDONLY_PROG};
use aya_ebpf::macros::{map, raw_tracepoint, uprobe, uretprobe};
#[cfg(not(feature = "inventory-only"))]
use aya_ebpf::maps::PerCpuHashMap;
use aya_ebpf::maps::ProgramArray;
use aya_ebpf::maps::ring_buf::RingBufEntry;
use aya_ebpf::maps::{Array, CgroupArray, HashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{ProbeContext, RawTracePointContext, RetProbeContext};
use aya_ebpf::{EbpfContext as _, helpers};
#[cfg(not(feature = "inventory-only"))]
use core::mem::MaybeUninit;
#[cfg(feature = "inventory-only")]
use p11scope_ebpf_common::INVENTORY_DISCOVERY_BYTES;
#[cfg(not(any(
    feature = "inventory-only",
    feature = "counter-counts",
    feature = "counter-timestamps"
)))]
use p11scope_ebpf_common::SlotStats;
#[cfg(not(any(
    feature = "inventory-only",
    feature = "counter-counts",
    feature = "counter-timestamps"
)))]
use p11scope_ebpf_common::bucket_of;
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::object_capture::{
    alias_capacity_core, alias_scan_core, decode_alias_capacity_layout, decode_alias_skip_layout,
    decode_request_cell_tag, decode_stable_kind_layout, handle_status, object_flag,
    pack_alias_scan, pack_stable_cell, request_cell_packed, request_cell_poison, stable_cell_core,
    stable_cell_poison, validate_target_span,
};
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::object_flow::{
    KEM_CAPTURE_WIRED, RefusedBaseOutcome, ReturnEventFacts, adapter_attributes_entry,
    adapter_derive_entry, adapter_emit_find_control, adapter_emit_get_control,
    adapter_fill_return_control, adapter_kem_entry, adapter_tail_fill, continuity_joins,
    decode_return_gate, emission_finalize, encode_return_gate, fill_call_event, join_refusal_bump,
    preserve_refused_base, refused_join_accounting,
};
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::object_journal::{
    JOURNAL_REASON_ABI_REFUSED, JOURNAL_REASON_IDENTITY_REFUSED, JOURNAL_REASON_INSERT_FAILED,
    JOURNAL_REASON_SCOPE_LOST, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
};
// Length-evidence vocabulary (v0.8.0 keymeta Task 2): the stash row,
// the 648 form and the trailer, used only by the journal-gated map
// and LENGTH arms below.
#[cfg(p11scope_journal_roots)]
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::object_flow::EvidenceStart;
#[cfg(p11scope_journal_roots)]
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::object_journal::{JournalEndFull, JournalEndLength, LengthTrailer};
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::object_wire::{
    OBJECT_ACTION_DECAPSULATE, OBJECT_ACTION_DERIVE, OBJECT_ACTION_ENCAPSULATE, OBJECT_ACTION_FIND,
    OBJECT_ACTION_IMPORT, OBJECT_ACTION_MAX, OBJECT_ACTION_NONE, OBJECT_GUARD_NONE,
    OBJECT_GUARD_SCALAR_DERIVE, OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64, ObjectCallWire,
    ObjectDescriptorWire, ObjectEventRecord, ObjectStart, object_result_arg7_address,
};
#[cfg_attr(feature = "inventory-only", allow(unused_imports))]
use p11scope_ebpf_common::{
    ARG_NONE, CFG_FLAGS, COALESCED_NO_HELPER_RC, CallStart, CallStartSeed, DISCOVERY_BYTES,
    DISCOVERY_COUNTER_CELLS, DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES,
    DISCOVERY_COUNTER_EXPORT_STATE_FAILURES, DISCOVERY_COUNTER_LOADER_HITS,
    DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES, DISCOVERY_COUNTER_RING_LOSS,
    DISCOVERY_EXEC_SAME_TASK_CANDIDATE, DISCOVERY_EXEC_UNKNOWN, DISCOVERY_INTERFACES,
    DISCOVERY_KIND_EXEC, DISCOVERY_KIND_FUNCTION_LIST_RETURN,
    DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_KIND_INTERFACE_LIST_SIZE,
    DISCOVERY_KIND_INTERFACE_RETURN,
    DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_LOADER, DISCOVERY_NAME_EXACT_STANDARD,
    DISCOVERY_NAME_NA, DISCOVERY_NAME_NULL, DISCOVERY_NAME_OTHER, DISCOVERY_NAME_UNREADABLE,
    DISCOVERY_STATUS_COALESCED_NO_HELPER, DISCOVERY_STATUS_LOADER_CONTEXT_INVALID,
    DISCOVERY_STATUS_READ_FAILURE, DISCOVERY_VERSION_NULL, DISCOVERY_VERSION_UNREADABLE,
    DiscoveryRecord, EVIDENCE_ABI_REFUSALS, EVIDENCE_CELLS, EVIDENCE_CGROUP_SCOPE_FAILURES,
    EVIDENCE_RING_LOSS, EVIDENCE_RV_UPDATE_FAILURES, EVIDENCE_SEMANTIC_CAPTURE_FAILURES,
    EVIDENCE_START_INSERT_FAILURES, EVIDENCE_UNMATCHED_RETURNS, EVIDENCE_UNREGISTERED_MECHANISMS,
    Event, EventRecord, FLAG_CGROUP_FILTER, FLAG_COUNT_ONLY_ARMED, FLAG_PID_FILTER,
    FLAG_POLICY_AGGREGATE, FLAG_POLICY_ALLOWLISTED, FLAG_SYSTEM_FILTER, FLAG_TRACK_SHORT_LIVED,
    FUNCTION_NAME_MAX_BYTES, FUNCTION_NONE,
    FunctionNameKey, ImageIdentity, InstanceContinuity, LOADER_STATE_PRESENT, LinuxLayout,
    MAX_DESCRIPTORS, MAX_MECH_SHAPES, MAX_SLOTS, MECH_NONE, NATIVE_OWNER_SLOT_BOUND, PAUSE_ARMED,
    PAUSE_REQUESTED, PRODUCED_CELLS, PRODUCED_DISCOVERY, PRODUCED_EVENTS, PauseKey, RING_BYTES,
    RV_ENTRIES, RvKey, SESSION_NONE, STACK_GUARD_ENTRIES,
    START_ENTRIES, STATE_DOMAIN_EXPORT, STATE_DOMAIN_SELECTION, SlotSemantics, StartKey,
    StartState, StateKey, TAIL_CALLS_ENTRIES, TAIL_CALLS_INTERFACE_WORKER_SLOT,
    TAIL_CALLS_NO_PRIVATE_STACK_INDEX, LoginUserType, capture, classify_exec_task,
    classify_task_newtask, cookie_descriptor, cookie_slot, decode_export_attach_cookie,
    discovery_pause_coalesced, discovery_pause_enabled, discovery_state_take_failed,
    discovery_state_take_scope_lost, discovery_table_slots, discovery_usable_prefix,
    discovery_version_class, event_type, image_pair_matches,
    interface_continuation_next, interface_continuation_pack, interface_continuation_unpack,
    interface_flags_class, lifecycle, normalize_target_word, read_ia32_arg_with,
    return_allows_mechanism, semantic_flags, shape, stop_gate_admit_with, target_layout_from_cs,
    target_stack_arg_address, target_word_end, valid_config, valid_loader_cookie, WordReader,
};
#[cfg(feature = "unsafe-unvalidated-metadata")]
use p11scope_ebpf_common::{
    EVIDENCE_TEMPLATE_TAIL_FAILURES, FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA, MAX_ATTRS,
    PAIR_CALLS_ENTRIES, PAIR_CALLS_SECOND_SLOT,
};
// Same-object nesting suppression (v081): the shared per-thread
// decision plus its evidence cells. Available everywhere
// return-paired entries count (Detailed, counter); Inventory
// usage probes are entry-only and carry no maps.
#[cfg(not(feature = "inventory-only"))]
use p11scope_ebpf_common::{
    evidence_table::{length_entry_descriptor, length_kind_for_descriptor},
    nest::{
        nest_entry_keeps_start, nest_on_return, nest_ret_sp, NestEntryVerdict, NestReturnVerdict,
        NestState,
        NEST_ENTRIES, SLOT_OBJECT_ID_MASK, SLOT_OBJECT_UNKNOWN,
    },
    EVIDENCE_NEST_SUPPRESSED, EVIDENCE_NEST_UNTRACKED,
};
// Staged token hit path (activation builds only): the pending status and
// the token shape rule. Undeclared until the build wires the gate.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
use p11scope_ebpf_common::{DISCOVERY_STATUS_LOADER_ACK_PENDING, valid_loader_token};
// Staged gate storage (activation builds only): the row and control
// value types behind the real map symbols.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
use p11scope_ebpf_common::{LOADER_GATE_SLOTS, LoaderGateControl, LoaderGateRow};

// Package G: the BPF slot universe and the native task-owner bound are one
// literal. Changing either without the other corrupts START ownership.
const _: () = assert!(MAX_SLOTS == NATIVE_OWNER_SLOT_BOUND);

#[cfg(feature = "counter-broad")]
const _: () = assert!(MAX_SLOTS == 512 && RV_ENTRIES == 4096 && START_ENTRIES == 16384);

#[cfg(feature = "counter-counts")]
type EndpointStats = p11scope_ebpf_common::CountStats;
#[cfg(feature = "counter-timestamps")]
type EndpointStats = p11scope_ebpf_common::TimestampStats;
#[cfg(not(any(
    feature = "inventory-only",
    feature = "counter-counts",
    feature = "counter-timestamps"
)))]
type EndpointStats = SlotStats;

// Fixed private artifact ABI: two sticky per-CPU u64 cells, or 16 bytes per
// possible CPU in addition to STATS/RV. No loader/accounting path is active.
#[cfg(feature = "counter-broad")]
const COUNTER_HEALTH_SATURATED: u32 = 0;
#[cfg(feature = "counter-broad")]
const COUNTER_HEALTH_CONTENDED: u32 = 1;

#[map]
static CONFIG: Array<u64> = Array::with_max_entries(2, BPF_F_RDONLY_PROG);

#[map]
static PID_FILTER: HashMap<u32, u64> = HashMap::with_max_entries(1024, BPF_F_RDONLY_PROG);

// I4 PID-scope birth identity (marker Detailed and journal objects): the
// PID scope target's thread-group start tick, published next to the PID
// at scope publication. The native exec birth compares it after its
// generation and control gates; a reused PID number carries another
// tick and is not born. Absent from every other flavor and build: no
// map, no gate, no read.
#[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
#[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
#[map]
static PID_START_TICK: HashMap<u32, u64> = HashMap::with_max_entries(1024, BPF_F_RDONLY_PROG);

#[map]
static CGROUP_FILTER: CgroupArray = CgroupArray::with_max_entries(1, 0);

#[cfg(not(feature = "inventory-only"))]
#[map]
static STATS: PerCpuArray<EndpointStats> = PerCpuArray::with_max_entries(MAX_SLOTS, 0);

#[cfg(feature = "counter-broad")]
#[map]
static COUNTER_HEALTH: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

#[cfg(not(feature = "inventory-only"))]
#[map]
static START: HashMap<StartKey, CallStart> = HashMap::with_max_entries(START_ENTRIES, 0);

// H7 slice B subordinate custody: one 432-byte row per required object call
// keyed by the START key, a loader-published frozen descriptor table, and a
// loader-verified zero template the native owner copies from (no 432-byte
// stack temporary anywhere on the insert path).
#[cfg(not(feature = "inventory-only"))]
#[map]
static OBJECT_START: HashMap<StartKey, ObjectStart> = HashMap::with_max_entries(START_ENTRIES, 0);

#[cfg(not(feature = "inventory-only"))]
#[map]
static OBJECT_DESCRIPTORS: Array<ObjectDescriptorWire> =
    Array::with_max_entries(MAX_DESCRIPTORS, BPF_F_RDONLY_PROG);

#[cfg(not(feature = "inventory-only"))]
#[map]
static OBJECT_ZERO: Array<ObjectStart> = Array::with_max_entries(1, BPF_F_RDONLY_PROG);

// Length-evidence stash (v0.8.0 keymeta Task 2, spec §8.2): one 32-byte
// row per in-flight call at a length endpoint, keyed by the START key.
// Journal builds only; the length programs insert on retention and
// delete on every return path, the native START removal retires the row
// with its START (so exit/exec cleanup cannot leak it), and the stop
// scrub empties it after quiescence. No shared row grows.
#[cfg(p11scope_journal_roots)]
#[cfg(not(feature = "inventory-only"))]
#[map]
static EVIDENCE_START: HashMap<StartKey, EvidenceStart> =
    HashMap::with_max_entries(START_ENTRIES, 0);

#[cfg(not(any(
    feature = "inventory-only",
    feature = "counts-bank-proof",
    feature = "timestamps-bank-proof",
    feature = "latency-bank-proof"
)))]
#[map]
static RV_COUNTS: PerCpuHashMap<RvKey, u64> = PerCpuHashMap::with_max_entries(RV_ENTRIES, 0);

#[cfg(not(feature = "inventory-only"))]
#[map]
static DESCRIPTORS: Array<SlotSemantics> =
    Array::with_max_entries(MAX_DESCRIPTORS, BPF_F_RDONLY_PROG);

/// In-place count-only downgrade (A′): one narrowing-only switch cell
/// per slot. A planner replace that only narrows a semantic slot to
/// count-only on the same object+offset flips the cell 0->1 while the
/// slot's link stays live, instead of detaching and reattaching. A set
/// cell narrows the call to descriptor 0 (COUNT_ONLY) although the
/// link cookie still names the downgraded semantic descriptor. Flags
/// 0, never frozen: userspace writes it while links are live. Absent
/// from Inventory and counter/bank-proof objects, which never take a
/// descriptor downgrade: those flavors compile neither this map nor the
/// entry-path read of it, so their map lists stay exactly as their
/// object checkers expect them.
#[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
#[map]
static SLOT_COUNT_ONLY: Array<u32> = Array::with_max_entries(MAX_SLOTS, 0);

/// Dense provider-object id per slot (v081 nesting suppression):
/// userspace records `PinnedObjectId + 1` here at attach, so 0 stays
/// [`SLOT_OBJECT_UNKNOWN`] (zero-init included). Plain `Array<u32>`,
/// flags 0, never frozen: slot replacement rewrites the cell.
/// Present everywhere return-paired entries count (Detailed,
/// counter); Inventory usage probes are entry-only, so call extents
/// never pair there and it carries no map. Detailed objects compile
/// the slot universe; bank objects compile the whole 8192 bank
/// universe (counter sessions never resize). Memory: 4 B per slot,
/// loader-sized for Detailed (512 base) and 8192 in bank objects.
#[cfg(all(
    not(feature = "inventory-only"),
    not(any(
        feature = "counts-bank-proof",
        feature = "timestamps-bank-proof",
        feature = "latency-bank-proof"
    ))
))]
#[map]
static SLOT_OBJECT: Array<u32> = Array::with_max_entries(MAX_SLOTS, 0);
#[cfg(all(
    not(feature = "inventory-only"),
    any(
        feature = "counts-bank-proof",
        feature = "timestamps-bank-proof",
        feature = "latency-bank-proof"
    )
))]
#[map]
static SLOT_OBJECT: Array<u32> = Array::with_max_entries(8192, 0);

/// Same-thread nesting state (v081): one row per thread with
/// tracked in-flight calls, deleted when the thread drains and
/// unconditionally at thread exit. Same flavor set as `SLOT_OBJECT`.
/// Memory: fixed 4096 rows of 136 B values plus kernel hash-bucket
/// overhead; never resized.
#[cfg(not(feature = "inventory-only"))]
#[map]
static NEST: HashMap<u64, NestState> = HashMap::with_max_entries(NEST_ENTRIES, 0);

/// Suppressed-firing counts (v081, `--count-internal-calls`): one
/// per-CPU counter per slot, bumped on every nesting-suppressed or
/// tail-jump-internal entry firing. Entry firings (not completions):
/// tail links never execute a return, so only entries count every
/// internal occurrence. Rendered only with the option; without it
/// the kernel still counts and the coverage line names the excluded
/// total. Same flavor set and sizing as `SLOT_OBJECT`: 8 B per slot
/// per CPU, loader-sized for Detailed (512 base) and 8192 in bank
/// objects.
#[cfg(all(
    not(feature = "inventory-only"),
    not(any(
        feature = "counts-bank-proof",
        feature = "timestamps-bank-proof",
        feature = "latency-bank-proof"
    ))
))]
#[map]
static INTERNAL: PerCpuArray<u64> = PerCpuArray::with_max_entries(MAX_SLOTS, 0);
#[cfg(all(
    not(feature = "inventory-only"),
    any(
        feature = "counts-bank-proof",
        feature = "timestamps-bank-proof",
        feature = "latency-bank-proof"
    )
))]
#[map]
static INTERNAL: PerCpuArray<u64> = PerCpuArray::with_max_entries(8192, 0);

/// Mechanism id -> parameter shape code, published by userspace from
/// pkcs11-types' registry. An unknown mechanism id looks up empty and is
/// treated as `shape::NONE`.
#[cfg(not(feature = "inventory-only"))]
#[map]
static MECH_SHAPE: HashMap<u64, u32> =
    HashMap::with_max_entries(MAX_MECH_SHAPES, BPF_F_RDONLY_PROG);

/// Attribute type -> allowlisted boolean mask. Keeping the catalog in a map
/// avoids multiplying verifier states by eleven match arms for every one of
/// the bounded template entries.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[map]
static ATTR_BOOL_BITS: HashMap<u32, u32> = HashMap::with_max_entries(16, BPF_F_RDONLY_PROG);

#[map]
static TAIL_CALLS: ProgramArray = ProgramArray::with_max_entries(TAIL_CALLS_ENTRIES, 0);

/// Never populated: the kernel-stack opt-out for the static endpoint
/// programs, which load with `expected_attach_type = BPF_TRACE_UPROBE_MULTI`
/// under the multi backend. Since CVE-2025-40123 (upstream 4540aed51b12,
/// backported to the stable series) a program array accepts only programs
/// with its owner's expected attach type, so these programs must not
/// reference TAIL_CALLS, whose owner is the plainly loaded interface
/// programs and worker. Userspace freezes it empty before any load.
#[map]
static STACK_GUARD: ProgramArray = ProgramArray::with_max_entries(STACK_GUARD_ENTRIES, 0);

/// The template-pair continuation: the pair program tail-calls slot 0 into
/// `p11_entry_template_second`. The pair loads for uprobe-multi under the
/// multi backend, so this array cannot be TAIL_CALLS (owned by the plainly
/// loaded programs since CVE-2025-40123): it is feature-only, referenced only
/// by the pair, and populated only with the continuation, which userspace
/// loads with the same expected attach type as the pair in each backend.
/// Userspace publishes the slot after the programs load, verifies the exact
/// read-back, then freezes the array.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[map]
static PAIR_CALLS: ProgramArray = ProgramArray::with_max_entries(PAIR_CALLS_ENTRIES, 0);

/// Keep this uprobe program on the task's own kernel stack.
///
/// From Linux 6.13 the x86 JIT runs a KPROBE-type program whose frame is at
/// least 64 bytes on a per-CPU *private stack*. Uprobe programs (classic and
/// multi) run preemptible (migrate-disabled only) and without a recursion
/// guard, so a second task running the same program on that CPU while the
/// first is preempted overwrites the first invocation's frame: keys, copied
/// START records, event bodies (live on 7.0: a return probe read another
/// thread's START key and the owner refused it as `start_key_mismatch`). The
/// verifier keeps the kernel stack for any program that contains a tail call,
/// so every uprobe program issues this one first. Its index is past the end of
/// the array, so the kernel never jumps and execution continues here; on
/// kernels without private stacks it is an equally harmless no-op.
///
/// Programs that always load plainly use TAIL_CALLS
/// ([`keep_kernel_stack`]); the programs userspace may load for uprobe-multi
/// under the multi backend (the static endpoints plus the template-second
/// continuation, which loads with its caller's attach type) use the empty
/// STACK_GUARD ([`keep_endpoint_stack`]), so each program array keeps one
/// expected attach type.
#[inline(always)]
fn keep_kernel_stack<C: aya_ebpf::EbpfContext>(ctx: &C) {
    // SAFETY: an out-of-range index makes bpf_tail_call return immediately.
    let _ = unsafe { TAIL_CALLS.tail_call(ctx, TAIL_CALLS_NO_PRIVATE_STACK_INDEX) };
}

/// [`keep_kernel_stack`] for the programs userspace may load with
/// `expected_attach_type = BPF_TRACE_UPROBE_MULTI`.
#[inline(always)]
fn keep_endpoint_stack<C: aya_ebpf::EbpfContext>(ctx: &C) {
    // SAFETY: STACK_GUARD is never populated and the index is out of range,
    // so bpf_tail_call returns immediately.
    let _ = unsafe { STACK_GUARD.tail_call(ctx, TAIL_CALLS_NO_PRIVATE_STACK_INDEX) };
}

/// Exact bounded standard function name -> stable shared-table id. Raw
/// `pFunctionName` bytes never leave the BPF stack.
#[cfg(not(feature = "inventory-only"))]
#[map]
static ASYNC_FUNCTIONS: HashMap<FunctionNameKey, u32> =
    HashMap::with_max_entries(128, BPF_F_RDONLY_PROG);

#[cfg(not(feature = "inventory-only"))]
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(RING_BYTES, 0);

#[map]
static EVIDENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(EVIDENCE_CELLS, 0);

/// Per-ring submitted records: the kernel half of the ring cross-check.
/// Bumped on every successful ring submit, beside the reserve-failure
/// counters, so a ring loss the failure counter missed is still found.
#[map]
static PRODUCED: PerCpuArray<u64> = PerCpuArray::with_max_entries(PRODUCED_CELLS, 0);

#[cfg(feature = "inventory-only")]
#[map]
static DISCOVERY: RingBuf = RingBuf::with_byte_size(INVENTORY_DISCOVERY_BYTES, 0);

#[cfg(not(feature = "inventory-only"))]
#[map]
static DISCOVERY: RingBuf = RingBuf::with_byte_size(DISCOVERY_BYTES, 0);

#[map]
static DISCOVERY_STATE: HashMap<StateKey, StartState> = HashMap::with_max_entries(64, 0);

#[map]
static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(DISCOVERY_COUNTER_CELLS, 0);

#[cfg(not(feature = "inventory-only"))]
#[map]
static PAUSE_PIDS: HashMap<PauseKey, u64> = HashMap::with_max_entries(1, 0);

/// Stop gate: bit 63 is the stop request, the low 63 bits count admitted
/// bodies. Userspace mmaps the single cell, so the map stays unfrozen and
/// Detailed-only.
#[cfg(not(feature = "inventory-only"))]
#[map]
static STOP_GATE: Array<u64> = Array::with_max_entries(1, BPF_F_MMAPABLE);

/// T-L2c loader gate storage (gate-1 builds): one single-word row per
/// loader slot plus the single control cell the L4b producer counts
/// in. Native `loader_gate.c` externs these symbols; host harnesses
/// define stub bytes instead of the real maps.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
#[map]
static LOADER_GATE: Array<LoaderGateRow> = Array::with_max_entries(LOADER_GATE_SLOTS, 0);

/// The gate control cell. BPF alone mutates while linked; userspace
/// publishes the limit and the row format before links and reads the
/// counters after.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
#[map]
static LOADER_GATE_CTL: Array<LoaderGateControl> = Array::with_max_entries(1, 0);

/// The userspace acknowledgement map: `ACK[slot]` holds the acknowledged
/// generation. Userspace alone writes (through the mapping, like
/// `STOP_GATE`); BPF only reads for exact equality and never clears.
/// The map stays unfrozen and Detailed-only.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
#[map]
static LOADER_GATE_ACK: Array<u64> = Array::with_max_entries(LOADER_GATE_SLOTS, BPF_F_MMAPABLE);

// Stop gate, counter cells, target reads and the scope decision.
include!("main/part_001.rs");

// Discovery records: reservation, export classification and in-flight state.
include!("main/part_002.rs");

// Roots for the function-list and interface discovery probes.
include!("main/part_003.rs");

// Loader, exec and exit events.
include!("main/part_004.rs");

// Attach-cookie slots and same-object nesting.
include!("main/part_005.rs");

// Unvalidated mechanism-parameter and template reads (diagnostic builds).
include!("main/part_006.rs");

// Entry arguments, shared scalar cells and the entry roots.
include!("main/part_007.rs");

unsafe extern "C" {
    fn p11_exec_dumpability() -> u32;
    fn p11_exec_kernel_thread() -> u32;
    // 6.14 Option B: exec-time exe-file identity. Out-words are stack
    // slots; nonzero return means both words were written.
    fn p11_exe_identity(dev: *mut u64, ino: *mut u64) -> u32;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_root_current_tag() -> u64;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_root_current_exit();
    #[cfg(any(not(feature = "inventory-only"), feature = "inventory-callers"))]
    fn p11_link_current_identity(out: *mut ImageIdentity) -> u32;
    #[cfg(any(not(feature = "inventory-only"), feature = "inventory-callers"))]
    #[cfg(not(feature = "counter-broad"))]
    fn p11_link_current_cookie() -> u64;
    /// Task 3 Stage A continuity halves (native instance_epoch.c): the entry
    /// half records the private probed address and entry stamp under the
    /// call's START key; the return half fills an `EventRecord`'s private
    /// tail in place. Both own their stack frames, so no probe frame grows.
    #[cfg(not(feature = "inventory-only"))]
    fn p11_instance_entry(key: *const StartKey, ip: u64, cookie: u64, exec_id: u64) -> u32;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_instance_return(key: *const StartKey, out: *mut InstanceContinuity) -> u32;
    /// Join-refusal accounting read (native image_identity_query.c): the
    /// raw image-coverage cell, or all-ones when unreadable (fail-closed).
    /// Every gated return arm consults it before counting a refused join.
    #[cfg(not(feature = "inventory-only"))]
    fn p11_instance_coverage_cell() -> u64;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_instance_exec() -> u32;
    /// Every ending thread: the last one takes a note of its process away.
    #[cfg(not(feature = "inventory-only"))]
    fn p11_instance_exit() -> u32;
    /// 6.14 Option A exit-time mapping summary (native
    /// instance_epoch.c, linked into Detailed and counter flavors):
    /// a no-create read of the exiting leader's record into the
    /// caller's summary. Only the Detailed kind-7 arm calls it.
    #[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
    fn p11_instance_exit_summary(out: *mut InstanceExitSummary) -> u32;
    /// H8-D post-attach birth marker (native instance_epoch.c, Detailed
    /// and journal): the exec half publishes READY on the leader row after
    /// closure; the gap half dirties it on an out-of-scope or refused
    /// call. Both own their frames; failures latch the control row.
    /// `pid_scope_tgid` is the PID scope target's tgid (0 under cgroup
    /// and system scope), checked against `PID_START_TICK` natively.
    #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
    #[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
    fn p11_instance_exec_birth(pid_scope_tgid: u32) -> u32;
    #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
    #[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
    fn p11_instance_scope_gap() -> u32;
    fn p11_owner_healthy() -> u32;
    fn p11_owner_cleanup() -> u32;
    /// H7 slice B subordinate custody (native task_owner.c): the query row
    /// hands a validated live side row to the return terminal drain (which
    /// checks agreement, then retires through the ordinary removal) and to
    /// return-phase fill; only ready authorizes reads.
    #[cfg(not(feature = "inventory-only"))]
    fn p11_object_side_get(
        key: *const StartKey,
        descriptor: u32,
        required: u32,
    ) -> *mut ObjectStart;
    /// H7 slice B fault leaf (native instance_epoch.c): advances the
    /// existing checked fault cell. Probe roots call it sequentially after
    /// an owner/custody failure, never nested inside an owner helper.
    #[cfg(not(feature = "inventory-only"))]
    fn p11_object_fault();
    #[cfg(not(feature = "inventory-only"))]
    fn p11_owner_start_get(key: *const StartKey, required: u32) -> *mut CallStart;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_owner_start_aggregate(key: *const StartKey, timestamp: u64) -> u32;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_owner_start_begin(key: *const StartKey, seed: *const CallStartSeed) -> *mut CallStart;
    #[cfg(not(feature = "inventory-only"))]
    fn p11_owner_start_remove(key: *const StartKey, required: u32) -> i64;
    fn p11_owner_discovery_get(key: *const StateKey, required: u32) -> *mut StartState;
    fn p11_owner_discovery_insert(
        key: *const StateKey,
        value: *const StartState,
        flags: u64,
    ) -> i64;
    fn p11_owner_discovery_remove(key: *const StateKey, required: u32) -> i64;
    /// Staged loader gate (native loader_gate.c, activation builds only):
    /// the probe-hit transaction plus the latch read that selects the
    /// producer decode. Both entry points validate and fail closed.
    #[allow(unexpected_cfgs)]
    #[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
    fn p11_loader_gate_hit(slot: u32, generation: u64) -> i64;
    #[allow(unexpected_cfgs)]
    #[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
    fn p11_loader_gate_cutover_latched() -> i64;
}

// START rows and object capture around one call.
include!("main/part_008.rs");

// The shared entry body.
include!("main/part_009.rs");

// Return roots, accounting and the ordinary return.
include!("main/part_010.rs");

// Returns of object calls.
include!("main/part_011.rs");

#[cfg(not(feature = "inventory-only"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn p11_link_fork_allowed() -> u32 {
    let Some(scope) = scope_auth() else {
        return 0;
    };
    // Fork birth records flow under cgroup and system scope alike; PID scope
    // tracks a single process and never needs them.
    if scope.flags & (FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER) == 0 {
        return 0;
    }
    u32::from(scope.flags & FLAG_POLICY_AGGREGATE == 0)
}

#[cfg(not(feature = "inventory-only"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn p11_link_emit_fork(
    child_pid: u32,
    clone_flags: u64,
    parent: *const ImageIdentity,
    child: *const ImageIdentity,
) -> u32 {
    // C calls synchronously with initialized stack pairs; no pointer escapes.
    if parent.is_null() || child.is_null() {
        return 0;
    }
    let image = unsafe { *parent };
    let child_image = unsafe { *child };
    if image.task_cookie == 0 || child_image.task_cookie == 0 {
        return 0;
    }
    let Some(event_type) = classify_task_newtask(clone_flags) else {
        return 0;
    };
    if child_pid == 0 {
        return 0;
    }
    let creator_tgid = helpers::bpf_get_current_pid_tgid() >> 32;
    let ev = Event {
        image,
        child_image,
        root_affiliation: unsafe { p11_root_current_tag() },
        pid_tgid: creator_tgid << 32,
        session: child_pid as u64,
        event_type,
        // Userspace exit matching orders generations by this stamp; an
        // unstamped (zero) FORK predates every exit and would retire a
        // live reuse successor with the dead generation.
        ts_ns: unsafe { helpers::bpf_ktime_get_ns() },
        ..Event::default()
    };
    // Every EVENTS record is an `EventRecord`; a FORK carries no call, so
    // its continuity tail is all zero (an invalid stamp).
    match EVENTS.reserve::<EventRecord>(0) {
        Some(mut event) => {
            event.write(EventRecord {
                event: ev,
                continuity: InstanceContinuity::default(),
            });
            event.submit(0);
            bump_produced(PRODUCED_EVENTS);
        }
        None => bump_evidence(EVIDENCE_RING_LOSS),
    }
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Appended so disabled proof preparation does not move ordinary BPF lines.
#[cfg(any(
    feature = "counts-bank-proof",
    feature = "timestamps-bank-proof",
    feature = "latency-bank-proof"
))]
mod counter_bank_proof;
#[cfg(any(
    feature = "counts-bank-proof",
    feature = "timestamps-bank-proof",
    feature = "latency-bank-proof"
))]
use counter_bank_proof::RV_COUNTS;
