//! SPDX-License-Identifier: GPL-2.0-only
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
    ObjectDescriptorWire, ObjectEventRecord, ObjectStart,
};
// Per-architecture result readers: the SysV stack-cell address helper
// is x86-only, the arg-7 predicate gates only the aarch64 register arm.
#[cfg(all(not(feature = "inventory-only"), not(bpf_target_arch = "aarch64")))]
use p11scope_ebpf_common::object_wire::object_result_arg7_address;
#[cfg(all(not(feature = "inventory-only"), bpf_target_arch = "aarch64"))]
use p11scope_ebpf_common::object_wire::descriptor_takes_arg7_result;
#[cfg_attr(feature = "inventory-only", allow(unused_imports))]
use p11scope_ebpf_common::{
    ARG_NONE, CFG_FLAGS, COALESCED_NO_HELPER_RC, CallStart, CallStartSeed, DISCOVERY_BYTES,
    DISCOVERY_COUNTER_CELLS, DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES,
    DISCOVERY_COUNTER_EXPORT_STATE_FAILURES, DISCOVERY_COUNTER_LOADER_HITS,
    DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES, DISCOVERY_COUNTER_RING_LOSS,
    DISCOVERY_EXEC_SAME_TASK_CANDIDATE, DISCOVERY_EXEC_UNKNOWN, DISCOVERY_INTERFACES,
    DISCOVERY_KIND_EXEC, DISCOVERY_KIND_FUNCTION_LIST_RETURN,
    DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_KIND_INTERFACE_RETURN,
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
    TAIL_CALLS_NO_PRIVATE_STACK_INDEX, USER_TYPE_NONE, capture, classify_exec_task,
    classify_task_newtask, cookie_descriptor, cookie_slot, decode_export_attach_cookie,
    discovery_pause_coalesced, discovery_pause_enabled, discovery_state_take_failed,
    discovery_state_take_scope_lost, discovery_table_slots, discovery_usable_prefix,
    discovery_version_class, event_type, finite_login_user_type, image_pair_matches,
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
/// descriptor downgrade — except the private image-bank-proof
/// Detailed object, which carries the map unused (Detailed without
/// counter-broad; the bank checker tolerates the extra map).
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

/// T-L2c loader gate storage (activation builds only): one row per
/// loader slot plus the single control cell the L4b producer counts
/// in. Native `loader_gate.c` externs these symbols; host harnesses
/// define stub bytes until activation wires the real maps.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
#[map]
static LOADER_GATE: Array<LoaderGateRow> = Array::with_max_entries(LOADER_GATE_SLOTS, 0);

/// The gate control cell. BPF alone mutates while linked; userspace
/// publishes the limit before links and reads the counters after.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
#[map]
static LOADER_GATE_CTL: Array<LoaderGateControl> = Array::with_max_entries(1, 0);

/// Stop-gate admission for the static Detailed programs. Reads the shared
/// word with a compare-exchange against (0, 0) and counts with a non-fetch
/// atomic add whose result is never consumed; the object checker proves the
/// fetch-free lowering in the built object. Returns true when the caller is
/// admitted and MUST call [`stop_gate_leave`] exactly once when its guarded
/// body has finished all capture accesses.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn stop_gate_enter() -> bool {
    let Some(cell) = STOP_GATE.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: the pointer is the live STOP_GATE cell for the whole program.
    // Compare-exchange against (0, 0) only reads the shared word, and the
    // deliberately unused fetch-add result selects the non-fetch BPF ATOMIC
    // ADD form, which the object checker verifies per program.
    stop_gate_admit_with(
        || unsafe {
            core::intrinsics::atomic_cxchg::<
                u64,
                { core::intrinsics::AtomicOrdering::AcqRel },
                { core::intrinsics::AtomicOrdering::Acquire },
            >(cell, 0, 0)
            .0
        },
        |delta| unsafe {
            let _ = core::intrinsics::atomic_xadd::<
                u64,
                u64,
                { core::intrinsics::AtomicOrdering::AcqRel },
            >(cell, delta as u64);
        },
    )
}

/// Release one [`stop_gate_enter`] admission. Key 0 of the one-entry
/// STOP_GATE Array resolves in practice, but the lookup CAN miss per the
/// verifier (map_value_or_null): the 5.15 verifier rejects an unchecked
/// dereference, so a null lookup skips the decrement. That path is
/// unreachable in practice — enter already resolved the same cell — and
/// balancing stays exact: the object checker proves a decrement on every
/// exit path.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn stop_gate_leave() {
    let Some(cell) = STOP_GATE.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: the pointer is the live STOP_GATE cell; the unused result
    // lowers to a non-fetch BPF ATOMIC ADD, object-checked as in enter.
    let _ = unsafe {
        core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(
            cell,
            u64::MAX,
        )
    };
}

/// Inventory builds have no STOP_GATE map and no stop protocol: the shared
/// discovery and lifecycle wrappers below admit unconditionally so both
/// flavors compile from one source. The no-op inlines away.
#[cfg(feature = "inventory-only")]
#[inline(always)]
fn stop_gate_enter() -> bool {
    true
}

/// Inventory release side of the no-op admission above.
#[cfg(feature = "inventory-only")]
#[inline(always)]
fn stop_gate_leave() {}

/// Does this call belong to the capture scope? With no filter configured
/// nothing is observed — scope is always explicit, and system-wide capture
/// requires the explicit system scope bit (never a missing filter).
/// Add to one per-CPU counter cell atomically. From Linux
/// 6.1 uprobe programs run migrate-disabled but preemptible, so another
/// program can run on this CPU between a plain load and store of the same
/// per-CPU cell and its increment is lost. The result is deliberately unused:
/// only the non-fetch BPF ATOMIC ADD lowers on this toolchain (a consumed
/// fetch-add does not). The private counter artifacts instead use the shared
/// bounded saturating CAS policy and expose sticky loss dispositions.
#[inline(always)]
fn counter_add(cell: *mut u64, delta: u64) {
    #[cfg(feature = "counter-broad")]
    {
        use p11scope_ebpf_common::counter_policy::{CounterUpdate, add_counter_with};
        // SAFETY: `cell` is a live map-value pointer. Each actual CAS follows
        // the shared bounded/saturating policy; a preempting writer may share
        // this CPU, so a plain load/store increment would lose counts.
        let update = add_counter_with(
            delta,
            || unsafe { cell.read_volatile() },
            |before, after| unsafe {
                core::intrinsics::atomic_cxchg::<
                    u64,
                    { core::intrinsics::AtomicOrdering::AcqRel },
                    { core::intrinsics::AtomicOrdering::Acquire },
                >(cell, before, after)
                .1
            },
        );
        let health = match update {
            CounterUpdate::Added => None,
            CounterUpdate::Saturated => Some(COUNTER_HEALTH_SATURATED),
            CounterUpdate::Contended => Some(COUNTER_HEALTH_CONTENDED),
        };
        if let Some(index) = health {
            if let Some(value) = COUNTER_HEALTH.get_ptr_mut(index) {
                // Every writer stores the same sticky one; no read clears it.
                unsafe { value.write_volatile(1) };
            }
        }
    }
    #[cfg(not(feature = "counter-broad"))]
    {
        // Preserve the ordinary/Inventory non-fetch atomic add unchanged.
        let _ = unsafe {
            core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(
                cell, delta,
            )
        };
    }
}

#[cfg(all(feature = "counter-broad", not(feature = "counter-counts")))]
#[inline(always)]
fn counter_max(cell: *mut u64, candidate: u64) {
    use p11scope_ebpf_common::counter_policy::{CounterMaxUpdate, max_counter_with};
    let update = max_counter_with(
        candidate,
        || unsafe { cell.read_volatile() },
        |before, after| unsafe {
            core::intrinsics::atomic_cxchg::<
                u64,
                { core::intrinsics::AtomicOrdering::AcqRel },
                { core::intrinsics::AtomicOrdering::Acquire },
            >(cell, before, after)
            .1
        },
    );
    if matches!(update, CounterMaxUpdate::Contended) {
        if let Some(value) = COUNTER_HEALTH.get_ptr_mut(COUNTER_HEALTH_CONTENDED) {
            unsafe { value.write_volatile(1) };
        }
    }
}

fn bump_evidence(index: u32) {
    if let Some(value) = EVIDENCE.get_ptr_mut(index) {
        counter_add(value, 1);
    }
}

#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn probe_layout(_ctx: &ProbeContext) -> Option<LinuxLayout> {
    // AArch64 builds admit only the LP64 lane (the manifest gate
    // refuses 32-bit compat admission there), so there is no selector
    // to read: the layout is LP64 by construction.
    Some(LinuxLayout::Lp64)
}

#[cfg(not(bpf_target_arch = "aarch64"))]
#[inline(always)]
fn probe_layout(ctx: &ProbeContext) -> Option<LinuxLayout> {
    target_layout_from_cs(unsafe { (*ctx.regs).cs as u64 })
}

#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn ret_probe_layout(_ctx: &RetProbeContext) -> Option<LinuxLayout> {
    Some(LinuxLayout::Lp64)
}

#[cfg(not(bpf_target_arch = "aarch64"))]
#[inline(always)]
fn ret_probe_layout(ctx: &RetProbeContext) -> Option<LinuxLayout> {
    target_layout_from_cs(unsafe { (*ctx.regs).cs as u64 })
}

/// Stack pointer of the probed task (aarch64 builds only; SysV
/// sites read `rsp` directly, unchanged from base).
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn regs_stack_pointer(ctx: &ProbeContext) -> u64 {
    unsafe { (*ctx.regs).sp as u64 }
}

/// Instruction pointer of the probed task (aarch64 builds only;
/// SysV sites read `rip` directly, unchanged from base).
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn regs_instruction_pointer(ctx: &ProbeContext) -> u64 {
    unsafe { (*ctx.regs).pc as u64 }
}

/// Stack pointer of the probed task at a return probe (aarch64
/// builds only; SysV sites read `rsp` directly, unchanged).
#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn ret_regs_stack_pointer(ctx: &RetProbeContext) -> u64 {
    unsafe { (*ctx.regs).sp as u64 }
}

#[inline(always)]
fn read_word(address: u64, layout: LinuxLayout) -> Result<u64, ()> {
    target_word_end(address, layout).ok_or(())?;
    match layout {
        LinuxLayout::Lp64 => {
            unsafe { helpers::bpf_probe_read_user(address as *const u64) }.map_err(|_| ())
        }
        LinuxLayout::Ilp32 => unsafe { helpers::bpf_probe_read_user(address as *const u32) }
            .map(u64::from)
            .map_err(|_| ()),
    }
}

// Zero-sized target-word reader for the shared object adapters. A plain
// method call, not a closure: no `FnMut::call_mut` shim is instantiated,
// so no 16-byte `Result` crosses a subprogram boundary (see `WordReader`).
struct BpfReader;

impl WordReader for BpfReader {
    #[inline(always)]
    #[allow(clippy::result_unit_err)]
    fn read_word(&mut self, addr: u64, layout: LinuxLayout) -> Result<u64, ()> {
        read_word(addr, layout)
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn read_bytes_user(address: u64, buf: &mut [u8], layout: LinuxLayout) -> Result<(), ()> {
    validate_target_span(address, buf.len() as u64, layout).ok_or(())?;
    unsafe { helpers::bpf_probe_read_user_buf(address as *const u8, buf) }.map_err(|_| ())
}

#[inline(always)]
fn read_interface(address: u64, layout: LinuxLayout) -> Result<[u64; 3], ()> {
    let last = address
        .checked_add(layout.word_bytes() as u64 * 2)
        .ok_or(())?;
    target_word_end(last, layout).ok_or(())?;
    match layout {
        LinuxLayout::Lp64 => {
            unsafe { helpers::bpf_probe_read_user(address as *const [u64; 3]) }.map_err(|_| ())
        }
        LinuxLayout::Ilp32 => unsafe { helpers::bpf_probe_read_user(address as *const [u32; 3]) }
            .map(|words| words.map(u64::from))
            .map_err(|_| ()),
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(always)]
fn read_word_pair(address: u64, layout: LinuxLayout) -> Result<[u64; 2], ()> {
    let second = address.checked_add(layout.word_bytes() as u64).ok_or(())?;
    target_word_end(second, layout).ok_or(())?;
    match layout {
        LinuxLayout::Lp64 => {
            unsafe { helpers::bpf_probe_read_user(address as *const [u64; 2]) }.map_err(|_| ())
        }
        LinuxLayout::Ilp32 => unsafe { helpers::bpf_probe_read_user(address as *const [u32; 2]) }
            .map(|words| words.map(u64::from))
            .map_err(|_| ()),
    }
}

const _: [(); 288] = [(); core::mem::size_of::<CallStart>()];

#[derive(Clone, Copy)]
#[repr(C)]
struct ScopeAuth {
    flags: u64,
    tgid: u32,
    _pad: u32,
    generation_token: u64,
}

const _: [(); 24] = [(); core::mem::size_of::<ScopeAuth>()];
const _: [(); 0] = [(); core::mem::offset_of!(ScopeAuth, flags)];
const _: [(); 8] = [(); core::mem::offset_of!(ScopeAuth, tgid)];
const _: [(); 12] = [(); core::mem::offset_of!(ScopeAuth, _pad)];
const _: [(); 16] = [(); core::mem::offset_of!(ScopeAuth, generation_token)];

fn scope_auth() -> Option<ScopeAuth> {
    if unsafe { p11_owner_healthy() } == 0 {
        return None;
    }
    let flags = CONFIG.get(CFG_FLAGS).copied().unwrap_or(0);
    #[cfg(not(feature = "inventory-only"))]
    let valid = valid_config(flags);
    // The Callers flavor is the only inventory build that arms the
    // exe-identity bit; every other inventory build keeps the exact
    // compares, so its object stays byte-identical without the bit.
    #[cfg(all(feature = "inventory-only", feature = "inventory-callers"))]
    let valid = p11scope_ebpf_common::valid_inventory_config(flags);
    #[cfg(all(feature = "inventory-only", not(feature = "inventory-callers")))]
    let valid = p11scope_ebpf_common::valid_inventory_config_exact(flags);
    if !valid {
        return None;
    }
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    if flags & FLAG_PID_FILTER != 0 {
        let token = unsafe { PID_FILTER.get(&tgid) }.copied().unwrap_or(0);
        if token != 0 {
            return Some(ScopeAuth {
                flags,
                tgid,
                _pad: 0,
                generation_token: token,
            });
        }
    }
    if flags & FLAG_CGROUP_FILTER != 0 {
        match CGROUP_FILTER.current_task_under_cgroup(0) {
            Ok(true) => {
                // Run-tree sessions publish PID_FILTER[owned child]
                // beside the cgroup: the child alone regains its
                // pause token, backstopping the owned loader arm.
                // Unowned cgroup sessions publish no PID rows, so
                // every other member reads zero — exactly the
                // pre-run-tree receipt. Inventory builds skip the
                // lookup entirely (no pause there), so their
                // objects stay byte-identical to the pre-run-tree
                // baseline.
                #[cfg(not(feature = "inventory-only"))]
                let token = unsafe { PID_FILTER.get(&tgid) }.copied().unwrap_or(0);
                #[cfg(feature = "inventory-only")]
                let token = 0;
                return Some(ScopeAuth {
                    flags,
                    tgid,
                    _pad: 0,
                    generation_token: token,
                });
            }
            Ok(false) => return None,
            Err(_) => {
                bump_evidence(EVIDENCE_CGROUP_SCOPE_FAILURES);
                return None;
            }
        }
    }
    // `valid_config` above guarantees exactly one scope bit, so reaching here
    // with the system bit set means PID and cgroup bits are both clear: every
    // task passes after the owner-health and config gates. No pause token —
    // pause stays off system scope (`valid_config` refuses the combination).
    if flags & FLAG_SYSTEM_FILTER != 0 {
        return Some(ScopeAuth {
            flags,
            tgid,
            _pad: 0,
            generation_token: 0,
        });
    }
    None
}

// A valid scope receipt always carries one nonzero scope bit. Keep its
// full flags as a scalar across the call boundary, so the entry/return
// callers do not each materialize Option<ScopeAuth>'s 32-byte output.
// Receipt consumers still call scope_auth directly for tgid/generation.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn scope_flags_word() -> u64 {
    let receipt = scope_auth();
    match receipt.as_ref() {
        // Volatile access must remain inside Some: LLVM may otherwise
        // speculate a load of the uninitialized None payload on BPF.
        Some(scope) => unsafe { core::ptr::addr_of!(scope.flags).read_volatile() },
        None => 0,
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn scope_flags() -> Option<u64> {
    let flags = scope_flags_word();
    (flags != 0).then_some(flags)
}

fn bump_discovery_counter(index: u32) {
    if let Some(value) = COUNTERS.get_ptr_mut(index) {
        counter_add(value, 1);
    }
}

fn bump_produced(index: u32) {
    if let Some(value) = PRODUCED.get_ptr_mut(index) {
        counter_add(value, 1);
    }
}

/// One source-bounded reservation/initializer path for every private
/// discovery record. The object checker proves that this always-inlined region
/// becomes 115 aligned u64 zero stores before any field use or submit.
#[inline(always)]
fn reserve_discovery() -> Option<RingBufEntry<DiscoveryRecord>> {
    let Some(mut entry) = DISCOVERY.reserve::<DiscoveryRecord>(0) else {
        bump_discovery_counter(DISCOVERY_COUNTER_RING_LOSS);
        return None;
    };
    let raw = entry.as_mut_ptr();
    let words = raw.cast::<u64>();
    // SAFETY: the reservation owns exactly one aligned 920-byte record. These
    // straight-line volatile stores cover word indices 0..=114 exactly once.
    unsafe {
        // DISCOVERY_INITIALIZER_BEGIN
        core::ptr::write_volatile(words.add(0), 0u64);
        core::ptr::write_volatile(words.add(1), 0u64);
        core::ptr::write_volatile(words.add(2), 0u64);
        core::ptr::write_volatile(words.add(3), 0u64);
        core::ptr::write_volatile(words.add(4), 0u64);
        core::ptr::write_volatile(words.add(5), 0u64);
        core::ptr::write_volatile(words.add(6), 0u64);
        core::ptr::write_volatile(words.add(7), 0u64);
        core::ptr::write_volatile(words.add(8), 0u64);
        core::ptr::write_volatile(words.add(9), 0u64);
        core::ptr::write_volatile(words.add(10), 0u64);
        core::ptr::write_volatile(words.add(11), 0u64);
        core::ptr::write_volatile(words.add(12), 0u64);
        core::ptr::write_volatile(words.add(13), 0u64);
        core::ptr::write_volatile(words.add(14), 0u64);
        core::ptr::write_volatile(words.add(15), 0u64);
        core::ptr::write_volatile(words.add(16), 0u64);
        core::ptr::write_volatile(words.add(17), 0u64);
        core::ptr::write_volatile(words.add(18), 0u64);
        core::ptr::write_volatile(words.add(19), 0u64);
        core::ptr::write_volatile(words.add(20), 0u64);
        core::ptr::write_volatile(words.add(21), 0u64);
        core::ptr::write_volatile(words.add(22), 0u64);
        core::ptr::write_volatile(words.add(23), 0u64);
        core::ptr::write_volatile(words.add(24), 0u64);
        core::ptr::write_volatile(words.add(25), 0u64);
        core::ptr::write_volatile(words.add(26), 0u64);
        core::ptr::write_volatile(words.add(27), 0u64);
        core::ptr::write_volatile(words.add(28), 0u64);
        core::ptr::write_volatile(words.add(29), 0u64);
        core::ptr::write_volatile(words.add(30), 0u64);
        core::ptr::write_volatile(words.add(31), 0u64);
        core::ptr::write_volatile(words.add(32), 0u64);
        core::ptr::write_volatile(words.add(33), 0u64);
        core::ptr::write_volatile(words.add(34), 0u64);
        core::ptr::write_volatile(words.add(35), 0u64);
        core::ptr::write_volatile(words.add(36), 0u64);
        core::ptr::write_volatile(words.add(37), 0u64);
        core::ptr::write_volatile(words.add(38), 0u64);
        core::ptr::write_volatile(words.add(39), 0u64);
        core::ptr::write_volatile(words.add(40), 0u64);
        core::ptr::write_volatile(words.add(41), 0u64);
        core::ptr::write_volatile(words.add(42), 0u64);
        core::ptr::write_volatile(words.add(43), 0u64);
        core::ptr::write_volatile(words.add(44), 0u64);
        core::ptr::write_volatile(words.add(45), 0u64);
        core::ptr::write_volatile(words.add(46), 0u64);
        core::ptr::write_volatile(words.add(47), 0u64);
        core::ptr::write_volatile(words.add(48), 0u64);
        core::ptr::write_volatile(words.add(49), 0u64);
        core::ptr::write_volatile(words.add(50), 0u64);
        core::ptr::write_volatile(words.add(51), 0u64);
        core::ptr::write_volatile(words.add(52), 0u64);
        core::ptr::write_volatile(words.add(53), 0u64);
        core::ptr::write_volatile(words.add(54), 0u64);
        core::ptr::write_volatile(words.add(55), 0u64);
        core::ptr::write_volatile(words.add(56), 0u64);
        core::ptr::write_volatile(words.add(57), 0u64);
        core::ptr::write_volatile(words.add(58), 0u64);
        core::ptr::write_volatile(words.add(59), 0u64);
        core::ptr::write_volatile(words.add(60), 0u64);
        core::ptr::write_volatile(words.add(61), 0u64);
        core::ptr::write_volatile(words.add(62), 0u64);
        core::ptr::write_volatile(words.add(63), 0u64);
        core::ptr::write_volatile(words.add(64), 0u64);
        core::ptr::write_volatile(words.add(65), 0u64);
        core::ptr::write_volatile(words.add(66), 0u64);
        core::ptr::write_volatile(words.add(67), 0u64);
        core::ptr::write_volatile(words.add(68), 0u64);
        core::ptr::write_volatile(words.add(69), 0u64);
        core::ptr::write_volatile(words.add(70), 0u64);
        core::ptr::write_volatile(words.add(71), 0u64);
        core::ptr::write_volatile(words.add(72), 0u64);
        core::ptr::write_volatile(words.add(73), 0u64);
        core::ptr::write_volatile(words.add(74), 0u64);
        core::ptr::write_volatile(words.add(75), 0u64);
        core::ptr::write_volatile(words.add(76), 0u64);
        core::ptr::write_volatile(words.add(77), 0u64);
        core::ptr::write_volatile(words.add(78), 0u64);
        core::ptr::write_volatile(words.add(79), 0u64);
        core::ptr::write_volatile(words.add(80), 0u64);
        core::ptr::write_volatile(words.add(81), 0u64);
        core::ptr::write_volatile(words.add(82), 0u64);
        core::ptr::write_volatile(words.add(83), 0u64);
        core::ptr::write_volatile(words.add(84), 0u64);
        core::ptr::write_volatile(words.add(85), 0u64);
        core::ptr::write_volatile(words.add(86), 0u64);
        core::ptr::write_volatile(words.add(87), 0u64);
        core::ptr::write_volatile(words.add(88), 0u64);
        core::ptr::write_volatile(words.add(89), 0u64);
        core::ptr::write_volatile(words.add(90), 0u64);
        core::ptr::write_volatile(words.add(91), 0u64);
        core::ptr::write_volatile(words.add(92), 0u64);
        core::ptr::write_volatile(words.add(93), 0u64);
        core::ptr::write_volatile(words.add(94), 0u64);
        core::ptr::write_volatile(words.add(95), 0u64);
        core::ptr::write_volatile(words.add(96), 0u64);
        core::ptr::write_volatile(words.add(97), 0u64);
        core::ptr::write_volatile(words.add(98), 0u64);
        core::ptr::write_volatile(words.add(99), 0u64);
        core::ptr::write_volatile(words.add(100), 0u64);
        core::ptr::write_volatile(words.add(101), 0u64);
        core::ptr::write_volatile(words.add(102), 0u64);
        core::ptr::write_volatile(words.add(103), 0u64);
        core::ptr::write_volatile(words.add(104), 0u64);
        core::ptr::write_volatile(words.add(105), 0u64);
        core::ptr::write_volatile(words.add(106), 0u64);
        core::ptr::write_volatile(words.add(107), 0u64);
        core::ptr::write_volatile(words.add(108), 0u64);
        core::ptr::write_volatile(words.add(109), 0u64);
        core::ptr::write_volatile(words.add(110), 0u64);
        core::ptr::write_volatile(words.add(111), 0u64);
        core::ptr::write_volatile(words.add(112), 0u64);
        core::ptr::write_volatile(words.add(113), 0u64);
        core::ptr::write_volatile(words.add(114), 0u64);
        // DISCOVERY_INITIALIZER_END
    }
    Some(entry)
}

#[inline(always)]
// PAUSE_WRITER_BEGIN
fn finish_discovery_record(
    mut entry: RingBufEntry<DiscoveryRecord>,
    scope: ScopeAuth,
    eligible: bool,
    pid_tgid: u64,
    #[allow(unused_mut)] mut status_flags: u8,
) {
    let raw = entry.as_mut_ptr();
    #[cfg(not(feature = "inventory-only"))]
    let (hook_ts_ns, send_signal_rc) =
        if discovery_pause_enabled(eligible, scope.flags, scope.generation_token) {
            let key = PauseKey {
                tgid: scope.tgid,
                pad: 0,
                generation_token: scope.generation_token,
            };
            if let Some(value) = PAUSE_PIDS.get_ptr_mut(&key) {
                // SAFETY: the pointer is the exact live map value for the full
                // generation key; this is the only kernel writer.
                let (previous, won) = unsafe {
                    core::intrinsics::atomic_cxchg::<
                        u64,
                        { core::intrinsics::AtomicOrdering::AcqRel },
                        { core::intrinsics::AtomicOrdering::Acquire },
                    >(value, PAUSE_ARMED, PAUSE_REQUESTED)
                };
                if won {
                    // SAFETY: the causal timestamp is immediately before the one
                    // finite SIGSTOP request and both helpers take scalar inputs.
                    let hook_ts_ns = unsafe { helpers::bpf_ktime_get_ns() };
                    let send_signal_rc = unsafe { helpers::bpf_send_signal(19) } as i64;
                    (hook_ts_ns, send_signal_rc)
                } else if discovery_pause_coalesced(previous, won) {
                    status_flags |= DISCOVERY_STATUS_COALESCED_NO_HELPER;
                    (
                        unsafe { helpers::bpf_ktime_get_ns() },
                        COALESCED_NO_HELPER_RC,
                    )
                } else {
                    (unsafe { helpers::bpf_ktime_get_ns() }, 0)
                }
            } else {
                (unsafe { helpers::bpf_ktime_get_ns() }, 0)
            }
        } else {
            (unsafe { helpers::bpf_ktime_get_ns() }, 0)
        };
    #[cfg(feature = "inventory-only")]
    let (hook_ts_ns, send_signal_rc) = {
        let _ = (scope, eligible);
        (unsafe { helpers::bpf_ktime_get_ns() }, 0i64)
    };
    // SAFETY: the shared initializer and all producer-specific writes finish
    // before this terminal timestamp/result sequence.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).hook_ts_ns), hook_ts_ns);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).pid_tgid), pid_tgid);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).status_flags), status_flags);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).send_signal_rc),
            send_signal_rc,
        );
    }
    entry.submit(0);
    bump_produced(PRODUCED_DISCOVERY);
}
// PAUSE_WRITER_END

struct ExportArgs {
    kind: u8,
    interface_index: u8,
    symbol_id: u32,
    announced_count: u32,
    address: u64,
}

/// Laid out by hand, with the tail padding named.
///
/// This struct is copied whole onto the BPF stack. Under `repr(Rust)` the
/// compiler ordered it with five trailing padding bytes that nothing wrote,
/// and LLVM widened the copy to 8-byte loads that span them. Verifiers before
/// ~6.5 refuse to read a stack byte that is neither MISC nor ZERO, so the copy
/// was rejected with `invalid read from stack off -72+3 size 8` and
/// `BPF_PROG_LOAD` returned EACCES -- on 5.15 and 6.2, while 6.5 and newer
/// accepted the very same object. Naming the padding and initialising it makes
/// the whole 32 bytes written, which every verifier accepts.
#[derive(Clone, Copy)]
#[repr(C)]
struct SelectionTransport {
    request_flags: u64,
    binding_id: u64,
    return_rv: u64,
    request_name_class: u8,
    request_version_class: u8,
    pause_eligible: bool,
    word_bytes: u8,
    _pad: [u8; 4],
}

// Three u64 (24) + four single bytes + four named pad bytes = 32, with no
// implicit padding left for a verifier to reject. Naming `_pad` in the
// assertion is the point: deleting it, reordering the fields or dropping
// `repr(C)` stops this compiling, instead of failing on somebody's 5.15
// kernel. A size check alone would not -- implicit padding keeps the size at
// 32 while leaving those bytes unwritten, which is exactly the bug.
const _: () = assert!(core::mem::offset_of!(SelectionTransport, word_bytes) == 27);
const _: () = assert!(core::mem::offset_of!(SelectionTransport, _pad) == 28);
const _: () = assert!(core::mem::size_of::<SelectionTransport>() == 32);

fn no_selection(layout: LinuxLayout) -> SelectionTransport {
    SelectionTransport {
        _pad: [0; 4],
        request_name_class: DISCOVERY_NAME_NA,
        request_version_class: DISCOVERY_VERSION_NULL,
        request_flags: 0,
        binding_id: 0,
        return_rv: 0,
        pause_eligible: true,
        word_bytes: layout.word_bytes() as u8,
    }
}

fn selection_layout(selection: &SelectionTransport) -> Option<LinuxLayout> {
    match selection.word_bytes {
        4 => Some(LinuxLayout::Ilp32),
        8 => Some(LinuxLayout::Lp64),
        _ => None,
    }
}

struct ExportPayload {
    record_meta: u64,
    announced_count: u32,
    table_ptr: u64,
    interface_flags: u64,
    selection: SelectionTransport,
}

#[inline(never)]
fn classify_direct_interface(
    mut record_meta: u64,
    announced_count: u32,
    address: u64,
    scope: &ScopeAuth,
    selection: &SelectionTransport,
) {
    let Some(layout) = selection_layout(selection) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return;
    };
    let mut read_failed = false;
    let mut interface_unreadable = false;
    let mut table_ptr = 0u64;
    let mut interface_flags = 0u64;
    let mut name_class = DISCOVERY_NAME_NA;

    if address == 0 {
        name_class = DISCOVERY_NAME_UNREADABLE;
        read_failed = true;
        interface_unreadable = true;
    } else {
        match read_interface(address, layout) {
            Ok([name, table, flags]) => {
                table_ptr = table;
                // The word behind a caller-writable pointer leaves this probe
                // only as a finite class, never verbatim.
                interface_flags = interface_flags_class(flags);
                if name == 0 {
                    name_class = DISCOVERY_NAME_NULL;
                } else {
                    let mut bytes = [0u8; 9];
                    let read = unsafe {
                        helpers::generated::bpf_probe_read_user_str(
                            bytes.as_mut_ptr().cast(),
                            bytes.len() as u32,
                            name as *const core::ffi::c_void,
                        )
                    };
                    if read < 0 {
                        name_class = DISCOVERY_NAME_UNREADABLE;
                        read_failed = true;
                    } else if read == 8 && bytes[..8] == *b"PKCS 11\0" {
                        name_class = DISCOVERY_NAME_EXACT_STANDARD;
                    } else {
                        name_class = DISCOVERY_NAME_OTHER;
                    }
                }
            }
            Err(_) => {
                name_class = DISCOVERY_NAME_UNREADABLE;
                read_failed = true;
                interface_unreadable = true;
            }
        }
    }

    record_meta = (record_meta & !(0xff00_0000u64 | 0x00ff_0000u64 | 1u64 << 25))
        | ((name_class as u64) << 16)
        | ((read_failed as u64) << 24)
        | ((interface_unreadable as u64) << 25);
    emit_export(
        &ExportPayload {
            record_meta,
            announced_count,
            table_ptr,
            interface_flags,
            selection: *selection,
        },
        scope,
    );
}

#[inline(never)]
fn classify_indirect_interface(
    record_meta: u64,
    announced_count: u32,
    pp_interface: u64,
    scope: &ScopeAuth,
    selection: &SelectionTransport,
) {
    let Some(layout) = selection_layout(selection) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return;
    };
    let interface_address = if pp_interface == 0 {
        0
    } else {
        let address = pp_interface;
        match read_word(address, layout) {
            Ok(pointer) => pointer,
            Err(_) => 0,
        }
    };
    classify_direct_interface(
        record_meta,
        announced_count,
        interface_address,
        scope,
        selection,
    );
}

#[inline(never)]
fn emit_export(payload: &ExportPayload, scope: &ScopeAuth) {
    let Some(layout) = selection_layout(&payload.selection) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return;
    };
    let Some(mut entry) = reserve_discovery() else {
        return;
    };
    let raw = entry.as_mut_ptr();
    let kind = payload.record_meta as u8;
    let interface_index = (payload.record_meta >> 8) as u8;
    let name_class = (payload.record_meta >> 16) as u8;
    let mut read_failed = (payload.record_meta >> 24) & 1 != 0;
    let interface_unreadable = (payload.record_meta >> 25) & 1 != 0;
    let symbol_id = (payload.record_meta >> 32) as u32;
    let selection = payload.selection;
    let read_table = name_class == DISCOVERY_NAME_NA || name_class == DISCOVERY_NAME_EXACT_STANDARD;
    let mut version_major = 0u8;
    let mut version_minor = 0u8;
    let mut selection_version_class = DISCOVERY_VERSION_NULL;
    let mut attempted = 0u8;
    let mut completed = 0u8;
    let mut walk_slots = 0u8;
    let mut read_version = false;
    if selection.return_rv != 0 {
        read_failed = false;
    } else if selection.binding_id != 0 {
        if interface_unreadable {
            selection_version_class = DISCOVERY_VERSION_UNREADABLE;
        } else if payload.table_ptr == 0 {
            read_failed = true;
        } else {
            read_version = true;
        }
    } else if read_table && !read_failed {
        read_version = true;
    }
    if read_version {
        // The getter has already published a table. An unreadable or unusual
        // version cannot erase readable common slots; failures remain explicit.
        if read_table {
            walk_slots = discovery_table_slots(kind, 0, 0);
        }
        match unsafe { helpers::bpf_probe_read_user(payload.table_ptr as *const [u8; 2]) } {
            Ok(version) => {
                if selection.binding_id != 0 {
                    selection_version_class = discovery_version_class(version[0], version[1]);
                    if name_class == DISCOVERY_NAME_EXACT_STANDARD {
                        walk_slots = discovery_table_slots(kind, version[0], version[1]);
                    }
                } else {
                    version_major = version[0];
                    version_minor = version[1];
                    walk_slots = discovery_table_slots(kind, version_major, version_minor);
                }
            }
            Err(_) => {
                if selection.binding_id != 0 {
                    selection_version_class = DISCOVERY_VERSION_UNREADABLE;
                }
                read_failed = true;
            }
        }
    }
    // Keep the width and address index opaque so LLVM cannot remove the
    // constant bound or advance a separate output pointer. Older verifiers
    // cannot recover the maximum width from every classifier lowering.
    let walk_slots = core::hint::black_box(walk_slots);
    let mut pointer_index = 0usize;
    while pointer_index < 104 {
        let slot_index = core::hint::black_box(pointer_index);
        if slot_index >= 104 || slot_index >= walk_slots as usize {
            break;
        }
        attempted += 1;
        let Some(address) = payload
            .table_ptr
            .checked_add(layout.word_bytes() as u64)
            .and_then(|base| base.checked_add(slot_index as u64 * layout.word_bytes() as u64))
        else {
            read_failed = true;
            break;
        };
        match read_word(address, layout) {
            Ok(pointer) => {
                // Keep the destination bound visible after a probe read can
                // make LLVM reload the spilled index in Inventory.
                let slot_index = core::hint::black_box(slot_index);
                if slot_index >= 104 {
                    read_failed = true;
                    break;
                }
                // SAFETY: slot_index is explicitly bounded below
                // DISCOVERY_POINTERS and the record is initialized.
                // Raw element arithmetic after that guard avoids an implicit
                // array-bounds panic subprogram in the BPF object.
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!((*raw).pointers)
                            .cast::<u64>()
                            .add(slot_index),
                        pointer,
                    );
                }
                completed += 1;
            }
            Err(_) => {
                read_failed = true;
                break;
            }
        }
        pointer_index += 1;
    }
    if read_failed {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
    }
    let usable = discovery_usable_prefix(read_failed, completed);

    let status = if read_failed {
        DISCOVERY_STATUS_READ_FAILURE
    } else {
        0
    };
    // SAFETY: the shared initializer completed before every field write.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).table_ptr), payload.table_ptr);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).interface_flags),
            payload.interface_flags,
        );
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).kind), kind);
        if selection.binding_id != 0 {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*raw).case_id),
                selection.request_name_class,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*raw).interface_index),
                selection.request_version_class,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*raw).return_rv),
                selection.return_rv,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*raw).request_flags),
                selection.request_flags,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*raw).binding_id),
                selection.binding_id,
            );
        }
        if selection.binding_id == 0 {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*raw).interface_index),
                interface_index,
            );
        }
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).name_class), name_class);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).usable_n), usable);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).pointers_attempted),
            attempted,
        );
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).completed_prefix), completed);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).version_major), version_major);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).version_minor), version_minor);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).selection_version_class),
            if selection.binding_id != 0 {
                selection_version_class
            } else {
                0
            },
        );
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).symbol_id), symbol_id);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).announced_count),
            payload.announced_count,
        );
    }
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    let pause_eligible = selection.pause_eligible;
    finish_discovery_record(entry, *scope, pause_eligible, pid_tgid, status);
}

#[inline(always)]
fn classify_export(args: &ExportArgs, scope: &ScopeAuth, layout: LinuxLayout) {
    let record_meta =
        args.kind as u64 | ((args.interface_index as u64) << 8) | ((args.symbol_id as u64) << 32);
    let mut read_failed = false;
    let table_ptr = match read_word(args.address, layout) {
        Ok(pointer) if pointer != 0 => pointer,
        _ => {
            read_failed = true;
            0
        }
    };
    emit_export(
        &ExportPayload {
            record_meta: record_meta | ((read_failed as u64) << 24),
            announced_count: args.announced_count,
            table_ptr,
            interface_flags: 0,
            selection: no_selection(layout),
        },
        scope,
    );
}

fn export_symbol_id(cookie: u64) -> Option<u32> {
    let (_, _, symbol_id) = decode_export_attach_cookie(cookie)?;
    Some(symbol_id)
}

fn export_state_key<C: aya_ebpf::EbpfContext>(ctx: &C) -> Option<StateKey> {
    let attach_cookie = unsafe { helpers::bpf_get_attach_cookie(ctx.as_ptr()) };
    export_symbol_id(attach_cookie)?;
    Some(StateKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        attach_cookie,
        domain: STATE_DOMAIN_EXPORT,
    })
}

fn insert_export_state(ctx: &ProbeContext, state: StartState) {
    if scope_auth().is_none() {
        return;
    }
    let Some(key) = export_state_key(ctx) else {
        return;
    };
    if owned_discovery_insert(&key, &state, aya_ebpf::bindings::BPF_NOEXIST as u64).is_err() {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
    }
}

fn take_export_state(ctx: &RetProbeContext, scoped: bool) -> Option<(StateKey, StartState)> {
    let key = export_state_key(ctx)?;
    let state = owned_discovery_get(&key, false).copied();
    let state_present = state.is_some();
    let removed = owned_discovery_remove(&key, state_present).is_ok();
    if discovery_state_take_failed(state_present, removed) {
        if scoped {
            bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        }
        return None;
    }
    if discovery_state_take_scope_lost(state_present, removed, scoped) {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        return None;
    }
    state.map(|state| (key, state))
}

fn discard_export_state(key: &StateKey) {
    let _ = owned_discovery_remove(key, false);
}

fn fail_export_state(key: &StateKey) {
    let _ = owned_discovery_remove(key, true);
    bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
}

fn finish_export_state(key: &StateKey) {
    if owned_discovery_remove(key, true).is_err() {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
    }
}

#[inline(always)]
fn selection_state_key<C: aya_ebpf::EbpfContext>(ctx: &C) -> Option<StateKey> {
    let attach_cookie = unsafe { helpers::bpf_get_attach_cookie(ctx.as_ptr()) };
    (attach_cookie != 0).then_some(StateKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        attach_cookie,
        domain: STATE_DOMAIN_SELECTION,
    })
}

fn classify_selection_name(pointer: u64) -> u8 {
    if pointer == 0 {
        return DISCOVERY_NAME_NULL;
    }
    let mut bytes = [0u8; 9];
    let read = unsafe {
        helpers::generated::bpf_probe_read_user_str(
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            pointer as *const core::ffi::c_void,
        )
    };
    if read < 0 {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        DISCOVERY_NAME_UNREADABLE
    } else if read == 8 && bytes[..8] == *b"PKCS 11\0" {
        DISCOVERY_NAME_EXACT_STANDARD
    } else {
        DISCOVERY_NAME_OTHER
    }
}

fn classify_selection_version(pointer: u64) -> u8 {
    if pointer == 0 {
        return DISCOVERY_VERSION_NULL;
    }
    match unsafe { helpers::bpf_probe_read_user(pointer as *const [u8; 2]) } {
        Ok([major, minor]) => discovery_version_class(major, minor),
        Err(_) => {
            bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
            DISCOVERY_VERSION_UNREADABLE
        }
    }
}

fn selection_request_word(name_class: u8, version_class: u8) -> u64 {
    u64::from(name_class) | (u64::from(version_class) << 8)
}

fn insert_selection_state(ctx: &ProbeContext, state: StartState) {
    let Some(key) = selection_state_key(ctx) else {
        return;
    };
    if owned_discovery_insert(&key, &state, aya_ebpf::bindings::BPF_NOEXIST as u64).is_err() {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
    }
}

fn take_selection_state(ctx: &RetProbeContext, scoped: bool) -> Option<(StateKey, StartState)> {
    let key = selection_state_key(ctx)?;
    let state = owned_discovery_get(&key, false).copied();
    let state_present = state.is_some();
    let removed = owned_discovery_remove(&key, state_present).is_ok();
    if discovery_state_take_failed(state_present, removed) {
        if scoped {
            bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        }
        return None;
    }
    if discovery_state_take_scope_lost(state_present, removed, scoped) {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        return None;
    }
    state.map(|state| (key, state))
}

#[uprobe]
pub fn function_list_entry(ctx: ProbeContext) -> u32 {
    keep_kernel_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = function_list_entry_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn function_list_entry_impl(ctx: ProbeContext) -> u32 {
    if scope_auth().is_none() {
        return 0;
    }
    let Some(layout) = probe_layout(&ctx) else {
        if let Some(key) = export_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let Ok(arg0) = arg_u64(&ctx, 0, layout) else {
        if let Some(key) = export_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return 0;
    };
    insert_export_state(
        &ctx,
        StartState {
            arg0,
            arg1: 0,
            arg2: 0,
        },
    );
    0
}

#[uretprobe]
pub fn function_list_return(ctx: RetProbeContext) -> u32 {
    keep_kernel_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = function_list_return_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn function_list_return_impl(ctx: RetProbeContext) -> u32 {
    let scope = scope_auth();
    if scope.is_none() {
        let _ = take_export_state(&ctx, false);
        return 0;
    }
    let Some(layout) = ret_probe_layout(&ctx) else {
        if let Some(key) = export_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let Some((key, state)) = take_export_state(&ctx, scope.is_some()) else {
        return 0;
    };
    let Some(scope) = scope else {
        return 0;
    };
    let rv = normalize_target_word(ctx.ret(), layout);
    if rv == 0 {
        let Some(symbol_id) = export_symbol_id(key.attach_cookie) else {
            bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
            return 0;
        };
        classify_export(
            &ExportArgs {
                kind: DISCOVERY_KIND_FUNCTION_LIST_RETURN,
                interface_index: 0,
                symbol_id,
                announced_count: 0,
                address: state.arg0,
            },
            &scope,
            layout,
        );
    }
    0
}

#[uprobe]
pub fn interface_list_entry(ctx: ProbeContext) -> u32 {
    keep_kernel_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = interface_list_entry_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn interface_list_entry_impl(ctx: ProbeContext) -> u32 {
    if scope_auth().is_none() {
        return 0;
    }
    let Some(layout) = probe_layout(&ctx) else {
        if let Some(key) = export_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let (Ok(arg0), Ok(arg1)) = (arg_u64(&ctx, 0, layout), arg_u64(&ctx, 1, layout)) else {
        if let Some(key) = export_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return 0;
    };
    insert_export_state(
        &ctx,
        StartState {
            arg0,
            arg1,
            arg2: 0,
        },
    );
    0
}

#[uretprobe]
pub fn interface_list_return(ctx: RetProbeContext) -> u32 {
    // Admission is carried across the tail call into interface_list_worker
    // (slot 0): a successful tail call never returns here, so no leave runs
    // before it; the worker releases the carried admission, and
    // fall-through runs fail_export_state, then leaves below.
    if !stop_gate_enter() {
        return 0;
    }
    let rc = interface_list_return_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn interface_list_return_impl(ctx: RetProbeContext) -> u32 {
    let scope = scope_auth();
    if scope.is_none() {
        let _ = take_export_state(&ctx, false);
        return 0;
    }
    let Some(layout) = ret_probe_layout(&ctx) else {
        if let Some(key) = export_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let Some((entry_key, state)) = take_export_state(&ctx, scope.is_some()) else {
        return 0;
    };
    let Some(_scope) = scope else {
        return 0;
    };
    let rv = normalize_target_word(ctx.ret(), layout);
    if rv != 0 {
        return 0;
    }
    let Ok(count) = read_word(state.arg1, layout) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return 0;
    };
    let active_count = count.min(u64::from(DISCOVERY_INTERFACES));
    if active_count == 0 {
        return 0;
    }
    if state.arg0 == 0 {
        return 0;
    }
    if state
        .arg0
        .checked_add((active_count - 1) * layout.interface().stride as u64)
        .and_then(|address| {
            address.checked_add(layout.interface().stride as u64 - layout.word_bytes() as u64)
        })
        .and_then(|address| target_word_end(address, layout))
        .is_none()
    {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return 0;
    }
    let Some(symbol_id) = export_symbol_id(entry_key.attach_cookie) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        return 0;
    };
    let Some(packed) = interface_continuation_pack(count, 0, symbol_id) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        return 0;
    };
    let key = StateKey {
        pid_tgid: entry_key.pid_tgid,
        attach_cookie: 0,
        domain: STATE_DOMAIN_EXPORT,
    };
    let continuation = StartState {
        arg0: state.arg0,
        arg1: packed,
        arg2: 0,
    };
    if owned_discovery_insert(&key, &continuation, aya_ebpf::bindings::BPF_NOEXIST as u64).is_err()
    {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        return 0;
    }
    unsafe { TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT) };
    fail_export_state(&key);
    0
}

#[uretprobe]
pub fn interface_list_worker(ctx: RetProbeContext) -> u32 {
    // Carried admission: interface_list_return entered before the tail call
    // (or the previous worker segment did) and did not leave, so this
    // continuation must not re-check the gate. Each segment either
    // tail-calls itself with the admission carried or finishes and leaves;
    // a failed tail call runs fail_export_state, then leaves below.
    let rc = interface_list_worker_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn interface_list_worker_impl(ctx: RetProbeContext) -> u32 {
    let key = StateKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        attach_cookie: 0,
        domain: STATE_DOMAIN_EXPORT,
    };
    let Some(scope) = scope_auth() else {
        let _ = owned_discovery_remove(&key, true);
        return 0;
    };
    let Some(layout) = ret_probe_layout(&ctx) else {
        let _ = owned_discovery_remove(&key, true);
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let Some(state) = (owned_discovery_get(&key, true)).copied() else {
        fail_export_state(&key);
        return 0;
    };
    if state.arg0 == 0 {
        fail_export_state(&key);
        return 0;
    }
    let Some((announced_count, interface_index, symbol_id)) =
        interface_continuation_unpack(state.arg1)
    else {
        fail_export_state(&key);
        return 0;
    };
    let active_count = u64::from(if announced_count < DISCOVERY_INTERFACES as u32 {
        announced_count
    } else {
        DISCOVERY_INTERFACES as u32
    });
    if active_count == 0 {
        fail_export_state(&key);
        return 0;
    }
    let Some(last_offset) = active_count
        .checked_sub(1)
        .and_then(|index| index.checked_mul(layout.interface().stride as u64))
    else {
        fail_export_state(&key);
        return 0;
    };
    if state
        .arg0
        .checked_add(last_offset)
        .and_then(|address| {
            address.checked_add(layout.interface().stride as u64 - layout.word_bytes() as u64)
        })
        .and_then(|address| target_word_end(address, layout))
        .is_none()
    {
        fail_export_state(&key);
        return 0;
    }
    let Some(interface_offset) =
        u64::from(interface_index).checked_mul(layout.interface().stride as u64)
    else {
        fail_export_state(&key);
        return 0;
    };
    let Some(address) = state.arg0.checked_add(interface_offset) else {
        fail_export_state(&key);
        return 0;
    };
    classify_direct_interface(
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN as u64
            | (u64::from(interface_index) << 8)
            | (u64::from(symbol_id) << 32),
        announced_count,
        address,
        &scope,
        &no_selection(layout),
    );

    let Some(next) = interface_continuation_next(state.arg1) else {
        finish_export_state(&key);
        return 0;
    };
    let continuation = StartState {
        arg0: state.arg0,
        arg1: next,
        arg2: 0,
    };
    if owned_discovery_insert(&key, &continuation, aya_ebpf::bindings::BPF_EXIST as u64).is_err() {
        fail_export_state(&key);
        return 0;
    }
    unsafe { TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT) };
    fail_export_state(&key);
    0
}

#[uprobe]
pub fn interface_entry(ctx: ProbeContext) -> u32 {
    keep_kernel_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = interface_entry_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn interface_entry_impl(ctx: ProbeContext) -> u32 {
    let Some(scope) = scope_auth() else {
        return 0;
    };
    let Some(layout) = probe_layout(&ctx) else {
        if let Some(key) = selection_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    if scope.flags & FLAG_POLICY_AGGREGATE != 0 {
        return 0;
    }
    let (Ok(name), Ok(version), Ok(pp_interface), Ok(flags)) = (
        arg_u64(&ctx, 0, layout),
        arg_u64(&ctx, 1, layout),
        arg_u64(&ctx, 2, layout),
        arg_u64(&ctx, 3, layout),
    ) else {
        if let Some(key) = selection_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES);
        return 0;
    };
    let request_name_class = classify_selection_name(name);
    let request_version_class = classify_selection_version(version);
    insert_selection_state(
        &ctx,
        StartState {
            arg0: pp_interface,
            arg1: selection_request_word(request_name_class, request_version_class),
            arg2: flags,
        },
    );
    0
}

#[uretprobe]
pub fn interface_return(ctx: RetProbeContext) -> u32 {
    keep_kernel_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = interface_return_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn interface_return_impl(ctx: RetProbeContext) -> u32 {
    let scope = scope_auth();
    if scope.is_none() {
        let _ = take_selection_state(&ctx, false);
        return 0;
    }
    let Some(layout) = ret_probe_layout(&ctx) else {
        if let Some(key) = selection_state_key(&ctx) {
            discard_export_state(&key);
        }
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    if scope
        .as_ref()
        .is_some_and(|scope| scope.flags & FLAG_POLICY_AGGREGATE != 0)
    {
        return 0;
    }
    let Some((key, state)) = take_selection_state(&ctx, scope.is_some()) else {
        return 0;
    };
    let Some(scope) = scope else {
        return 0;
    };
    let rv = normalize_target_word(ctx.ret(), layout);
    let selection = SelectionTransport {
        _pad: [0; 4],
        request_name_class: state.arg1 as u8,
        request_version_class: (state.arg1 >> 8) as u8,
        request_flags: state.arg2,
        binding_id: key.attach_cookie,
        return_rv: rv,
        pause_eligible: rv == 0,
        word_bytes: layout.word_bytes() as u8,
    };
    if rv != 0 {
        emit_export(
            &ExportPayload {
                record_meta: DISCOVERY_KIND_INTERFACE_RETURN as u64,
                announced_count: 0,
                table_ptr: 0,
                interface_flags: 0,
                selection,
            },
            &scope,
        );
    } else {
        classify_indirect_interface(
            DISCOVERY_KIND_INTERFACE_RETURN as u64,
            0,
            state.arg0,
            &scope,
            &selection,
        );
    }
    0
}

fn loader_cookie_of(ctx: &ProbeContext) -> u64 {
    unsafe { helpers::bpf_get_attach_cookie(ctx.as_ptr()) }
}

#[cfg(bpf_target_arch = "aarch64")]
fn loader_runtime_ip(ctx: &ProbeContext) -> u64 {
    let helper_ip = unsafe { helpers::bpf_get_func_ip(ctx.as_ptr()) };
    if helper_ip != 0 {
        helper_ip
    } else {
        // Linux aarch64 uprobe pt_regs contains the adjusted runtime IP.
        regs_instruction_pointer(ctx)
    }
}

#[cfg(not(bpf_target_arch = "aarch64"))]
fn loader_runtime_ip(ctx: &ProbeContext) -> u64 {
    let helper_ip = unsafe { helpers::bpf_get_func_ip(ctx.as_ptr()) };
    if helper_ip != 0 {
        helper_ip
    } else {
        // Linux x86-64 uprobe pt_regs contains the adjusted runtime IP.
        unsafe { (*ctx.regs).rip as u64 }
    }
}

#[uprobe]
pub fn dl_debug_state(ctx: ProbeContext) -> u32 {
    keep_kernel_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = dl_debug_state_impl(ctx);
    stop_gate_leave();
    rc
}

#[inline(always)]
fn dl_debug_state_impl(ctx: ProbeContext) -> u32 {
    let Some(scope) = scope_auth() else {
        return 0;
    };
    let Some(layout) = probe_layout(&ctx) else {
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    bump_discovery_counter(DISCOVERY_COUNTER_LOADER_HITS);
    let cookie = loader_cookie_of(&ctx);
    // Path selection before any reservation (activation builds only):
    // once the gate latch flips, hits decode as tokens and the token
    // emitter reserves its own entry. Before the latch the old decode
    // runs unchanged, and nothing admits. Neither arm holds a
    // reservation across this branch, so none can leak.
    #[allow(unexpected_cfgs)]
    #[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
    if loader_gate_latched_for_producer() {
        return emit_loader_token_record(ctx, scope, layout, cookie);
    }
    emit_loader_legacy_record(ctx, scope, layout, cookie)
}

/// Legacy loader hit path: old-cookie decode with its own reservation.
/// Split from the impl so path selection precedes every reserve.
#[inline(always)]
fn emit_loader_legacy_record(
    ctx: ProbeContext,
    scope: ScopeAuth,
    layout: LinuxLayout,
    cookie: u64,
) -> u32 {
    let Some(mut entry) = reserve_discovery() else {
        return 0;
    };
    let raw = entry.as_mut_ptr();
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    let state_present = cookie & LOADER_STATE_PRESENT != 0;
    if !valid_loader_cookie(cookie) {
        // SAFETY: invalid-cookie records stay zero outside these finite fields.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).kind), DISCOVERY_KIND_LOADER);
        }
        finish_discovery_record(
            entry,
            scope,
            false,
            pid_tgid,
            DISCOVERY_STATUS_LOADER_CONTEXT_INVALID,
        );
        return 0;
    }

    let hook_ip = normalize_target_word(loader_runtime_ip(&ctx), layout);
    if hook_ip == 0 {
        bump_discovery_counter(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES);
        entry.discard(0);
        return 0;
    }
    let mut r_state = 0u32;
    if state_present {
        let delta = (cookie as i64) >> 9;
        let r_state_address = if delta >= 0 {
            hook_ip.checked_add(delta as u64)
        } else {
            hook_ip.checked_sub(delta.unsigned_abs())
        };
        match r_state_address.filter(|address| {
            layout == LinuxLayout::Lp64
                || address
                    .checked_add(core::mem::size_of::<u32>() as u64 - 1)
                    .is_some_and(|end| end <= u32::MAX as u64)
        }) {
            Some(address) => match unsafe { helpers::bpf_probe_read_user(address as *const u32) } {
                Ok(value) => r_state = value,
                Err(_) => bump_discovery_counter(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES),
            },
            None => bump_discovery_counter(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES),
        }
    }
    // SAFETY: the shared initializer completed before every field write.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).table_ptr), hook_ip);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).kind), DISCOVERY_KIND_LOADER);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).case_id),
            (cookie & 0xff) as u8,
        );
        // The full cookie word rides along for the token path; the old
        // decode still keys on the slot byte above.
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).binding_id), cookie);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).announced_count), r_state);
    }
    finish_discovery_record(entry, scope, true, pid_tgid, 0);
    0
}

/// Staged producer latch read (activation builds only): true once the
/// gate cutover has flipped, selecting token decode in the hit path.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
fn loader_gate_latched_for_producer() -> bool {
    // SAFETY: the latch entry point only reads the control word.
    unsafe { p11_loader_gate_cutover_latched() == 1 }
}

/// Staged token hit path (activation builds only): one native
/// transaction resolves the token with exactly-once accounting, so the
/// probe never touches a counting lookup. Nonnegative resolves to a
/// healthy record, -2 waits as acknowledgement-pending, anything else
/// negative stays an invalid record.
#[allow(unexpected_cfgs)]
#[cfg(all(p11scope_loader_gate, not(feature = "inventory-only")))]
fn emit_loader_token_record(
    ctx: ProbeContext,
    scope: ScopeAuth,
    layout: LinuxLayout,
    cookie: u64,
) -> u32 {
    // SAFETY: the transaction validates its arguments and fails
    // closed; only a nonnegative return admitted or resolved a row.
    let slot = (cookie & 0xff) as u32;
    let generation = cookie >> 8;
    let mut status = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
    let mut publish = false;
    if valid_loader_token(cookie) {
        match unsafe { p11_loader_gate_hit(slot, generation) } {
            resolved if resolved >= 0 => {
                status = 0;
                publish = true;
            }
            -2 => {
                status = DISCOVERY_STATUS_LOADER_ACK_PENDING;
                publish = true;
            }
            _ => {}
        }
    }
    if !publish {
        let Some(mut entry) = reserve_discovery() else {
            return 0;
        };
        let raw = entry.as_mut_ptr();
        // SAFETY: invalid-cookie records stay zero outside these finite fields.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).kind), DISCOVERY_KIND_LOADER);
        }
        let pid_tgid = helpers::bpf_get_current_pid_tgid();
        finish_discovery_record(
            entry,
            scope,
            false,
            pid_tgid,
            DISCOVERY_STATUS_LOADER_CONTEXT_INVALID,
        );
        return 0;
    }
    let hook_ip = normalize_target_word(loader_runtime_ip(&ctx), layout);
    if hook_ip == 0 {
        bump_discovery_counter(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES);
        return 0;
    }
    let Some(mut entry) = reserve_discovery() else {
        return 0;
    };
    let raw = entry.as_mut_ptr();
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    // SAFETY: the shared initializer completed before every field write.
    // Token records carry no runtime-state read: announced stays zero
    // and the runtime signal is restored on the userspace side.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).table_ptr), hook_ip);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).kind), DISCOVERY_KIND_LOADER);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).case_id), slot as u8);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).binding_id), cookie);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).announced_count), 0);
    }
    finish_discovery_record(entry, scope, true, pid_tgid, status);
    0
}

/// 6.14 Option A exit-time mapping summary. Mirrors `struct
/// instance_exit_summary` in native/instance_epoch.h: eight slot+1
/// cells then the record flag word, all u64. Detailed only; the
/// kind-7 arm below is the sole user.
#[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
#[repr(C)]
struct InstanceExitSummary {
    slot_plus1: [u64; p11scope_ebpf_common::instance::RECORD_SLOTS],
    flags: u64,
}

/// Native record flag bits, aliased from the canonical
/// `instance::RECORD_*` consts (pinned against the C header by the
/// ebpf-common remap contract test): the exit hook projects each set
/// bit to the ABI status bit one position higher and drops the rest.
/// Detailed only; no kernel state means "hooks refused", so the
/// 0x40 bit is never projected here.
#[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
const EXIT_MAP_NATIVE_SHARED_MM: u64 = p11scope_ebpf_common::instance::RECORD_SHARED_MM;
#[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
const EXIT_MAP_NATIVE_OVERFLOW: u64 = p11scope_ebpf_common::instance::RECORD_OVERFLOW;
#[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
const EXIT_MAP_NATIVE_LOCAL_FAULT: u64 = p11scope_ebpf_common::instance::RECORD_LOCAL_FAULT;

#[inline(never)]
fn emit_lifecycle(kind: u8, case_id: u8, scope: ScopeAuth, pause_eligible: bool) {
    let Some(mut entry) = reserve_discovery() else {
        return;
    };
    let raw = entry.as_mut_ptr();
    // SAFETY: the shared initializer completed before every field write.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).kind), kind);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).case_id), case_id);
    }
    // ScopeAuth was admitted by the lifecycle root and this reservation
    // succeeded. Only EXEC owns this private word; all other kinds retain
    // the initializer's zero. InventoryGlobal carries no identity allocator.
    // PID scope admits a lifecycle record on the tgid number alone, which a
    // process that later reuses the target's PID also passes (only the
    // entries' kernel pid filter holds the original task), so PID scope
    // never acquires a ticket: its EXEC carries zero, unavailable.
    // The ticket is stamped only where a consumer reads it: unconditionally
    // in InventoryCallers, and in Detailed only while short-lived tracking
    // is armed outside aggregate captures. Counter flavors compile it out.
    #[cfg(any(not(feature = "inventory-only"), feature = "inventory-callers"))]
    #[cfg(not(feature = "counter-broad"))]
    if kind == DISCOVERY_KIND_EXEC && scope.flags & FLAG_PID_FILTER == 0 {
        #[cfg(feature = "inventory-callers")]
        let armed = true;
        #[cfg(not(feature = "inventory-callers"))]
        let armed = scope.flags & FLAG_TRACK_SHORT_LIVED != 0
            && scope.flags & FLAG_POLICY_AGGREGATE == 0;
        if armed {
            let ticket = unsafe { p11_link_current_cookie() };
            unsafe {
                core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).binding_id), ticket);
            }
        }
    }
    // 6.14 Option B: the exe (s_dev, i_ino) pair rides pointers[0..2]
    // only when extensive mode is armed for this capture. In every
    // flavor (the ticket above stays flavor-gated): the kernel read
    // never happens otherwise — not captured but unclassified is
    // forbidden. Inventory-callers captures outside PID scope arm the bit
    // (the only inventory captures whose EXEC
    // records carry a joinable ticket); every other inventory
    // capture stays disarmed. A failed kernel read keeps the
    // initializer's zeroed pair, which userspace treats as absent.
    if kind == DISCOVERY_KIND_EXEC && scope.flags & FLAG_TRACK_SHORT_LIVED != 0 {
        let mut dev = 0u64;
        let mut ino = 0u64;
        if unsafe { p11_exe_identity(&mut dev, &mut ino) } != 0 {
            unsafe {
                core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).pointers[0]), dev);
                core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).pointers[1]), ino);
            }
        }
    }
    // 6.14 Option A: the exit-time mapping summary rides
    // pointers[0..8] (slot+1 cells) and status_flags (the remapped
    // record bits) only for kind 7, only in Detailed objects. The
    // helper reads the exiting leader's existing record and nothing
    // else; a missing record contributes zero cells and no flags.
    // All other kinds retain the initializer's zeros, so their
    // records are byte-identical with or without this arm.
    #[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
    let mut exit_map_status = 0u8;
    #[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
    if kind == p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT_MAPPINGS {
        let mut summary = InstanceExitSummary {
            slot_plus1: [0; p11scope_ebpf_common::instance::RECORD_SLOTS],
            flags: 0,
        };
        let _ = unsafe { p11_instance_exit_summary(&mut summary) };
        if summary.flags & EXIT_MAP_NATIVE_SHARED_MM != 0 {
            exit_map_status |= p11scope_ebpf_common::DISCOVERY_STATUS_EXIT_MAP_SHARED_MM;
        }
        if summary.flags & EXIT_MAP_NATIVE_OVERFLOW != 0 {
            exit_map_status |= p11scope_ebpf_common::DISCOVERY_STATUS_EXIT_MAP_OVERFLOW;
        }
        if summary.flags & EXIT_MAP_NATIVE_LOCAL_FAULT != 0 {
            exit_map_status |= p11scope_ebpf_common::DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT;
        }
        for (index, cell) in summary.slot_plus1.iter().enumerate() {
            unsafe {
                core::ptr::write_volatile(
                    core::ptr::addr_of_mut!((*raw).pointers[index]),
                    *cell,
                );
            }
        }
    }
    #[cfg(any(feature = "inventory-only", feature = "counter-broad"))]
    let exit_map_status = 0u8;
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    finish_discovery_record(entry, scope, pause_eligible, pid_tgid, exit_map_status);
}

#[raw_tracepoint(tracepoint = "sched_process_exec")]
pub fn sched_process_exec(_ctx: RawTracePointContext) -> u32 {
    if !stop_gate_enter() {
        return 0;
    }
    let rc = sched_process_exec_impl(_ctx);
    stop_gate_leave();
    rc
}

/// I4 PID-scope birth identity: the tgid the native exec birth checks
/// against `PID_START_TICK`. Under PID scope it is the target `scope_auth`
/// admitted by number; cgroup and system scopes pass 0 and are unchanged.
#[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
#[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
#[inline(always)]
fn pid_scope_tgid(scope: &ScopeAuth) -> u32 {
    if scope.flags & FLAG_PID_FILTER != 0 {
        scope.tgid
    } else {
        0
    }
}

#[inline(always)]
fn sched_process_exec_impl(_ctx: RawTracePointContext) -> u32 {
    // Mandatory current-physical-task cleanup precedes all capture filters.
    // A failed custody settlement is capture loss: invalidate the audit
    // before lifecycle bookkeeping, then continue mandatorily. Only 1 is
    // failure; 2 (a healthy settle that abandoned a live START) is not.
    #[cfg(not(feature = "inventory-only"))]
    if unsafe { p11_owner_cleanup() } == 1 {
        unsafe { p11_object_fault() };
    }
    #[cfg(feature = "inventory-only")]
    let _ = unsafe { p11_owner_cleanup() };
    // The info stash is a Rust map the native cleanup cannot see: scrub
    // this thread's rows here, mandatorily, next to owner cleanup.
    #[cfg(all(feature = "inventory-only", not(feature = "stub-object-attributes")))]
    inventory_info::scrub_info_exit(helpers::bpf_get_current_pid_tgid());
    // v081 nesting suppression: an exec with in-flight tracked calls
    // strands their frames (the calls never return and the TID stays),
    // so the row goes here, after the mandatory cleanup above (which
    // never returns) and before any filter. The new image starts
    // outermost.
    #[cfg(not(feature = "inventory-only"))]
    let _ = NEST.remove(&helpers::bpf_get_current_pid_tgid());
    // Task 3 Stage A: a new mm ends CLONE_VM sharing for this process.
    #[cfg(not(feature = "inventory-only"))]
    unsafe {
        p11_instance_exec()
    };
    if let Some(scope) = scope_auth() {
        // H8-D birth marker: an in-scope exec after closure publishes
        // READY (Detailed and journal share; scope-gated, never charged
        // outside scope). I4: under PID scope the native body births only
        // the target process itself (start-time witness after the gen
        // gate); a reused PID number gains no row, charge or exec-ID read.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
        unsafe {
            p11_instance_exec_birth(pid_scope_tgid(&scope));
        }
        let old_pid = _ctx.arg::<u64>(1);
        let pid_tgid = helpers::bpf_get_current_pid_tgid();
        // Replacement/invalid IDs need no kernel dumpability read. Equal
        // leader IDs still require the checked current-kernel predicate.
        let mut class = classify_exec_task(old_pid, pid_tgid, 1);
        if class == DISCOVERY_EXEC_SAME_TASK_CANDIDATE {
            class = classify_exec_task(old_pid, pid_tgid, unsafe { p11_exec_dumpability() });
        }
        emit_lifecycle(DISCOVERY_KIND_EXEC, class, scope, true);
    }
    0
}

#[raw_tracepoint(tracepoint = "sched_process_exit")]
pub fn sched_process_exit(_ctx: RawTracePointContext) -> u32 {
    if !stop_gate_enter() {
        return 0;
    }
    let rc = sched_process_exit_impl(_ctx);
    stop_gate_leave();
    rc
}

/// Cleanup outcome for a healthy settle that abandoned at least one live
/// START (mirrors `P11_OWNER_CLEANUP_ABANDONED_START` in task_owner.h;
/// pinned by test). Only 1 is failure.
#[cfg(p11scope_birth_marker)]
#[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
const OWNER_CLEANUP_ABANDONED_START: u32 = 2;

#[inline(always)]
fn sched_process_exit_impl(_ctx: RawTracePointContext) -> u32 {
    // Retained original keys also cover fatal nonleader post-de_thread exit.
    // A failed custody settlement is capture loss: invalidate the audit
    // before lifecycle bookkeeping, then continue mandatorily. Only 1 is
    // failure; 2 (a healthy settle that abandoned a live START) is not.
    #[cfg(not(feature = "inventory-only"))]
    let cleanup = unsafe { p11_owner_cleanup() };
    #[cfg(not(feature = "inventory-only"))]
    if cleanup == 1 {
        unsafe { p11_object_fault() };
    }
    // H8-D birth marker: a call that entered in scope but never returned,
    // reclaimed here at thread exit, is an uncaptured call, so it dirties
    // the leader row.
    #[cfg(p11scope_birth_marker)]
    #[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
    if cleanup == OWNER_CLEANUP_ABANDONED_START {
        unsafe {
            p11_instance_scope_gap();
        }
    }
    #[cfg(feature = "inventory-only")]
    let _ = unsafe { p11_owner_cleanup() };
    #[cfg(not(feature = "inventory-only"))]
    unsafe {
        p11_root_current_exit()
    };
    // The info stash is a Rust map the native cleanup cannot see: scrub
    // this thread's rows here, mandatorily, after the affiliation
    // teardown (the hook-order pin keeps root cleanup adjacent to owner
    // cleanup; this arm is cfg-exclusive with it, so no build observes
    // both).
    #[cfg(all(feature = "inventory-only", not(feature = "stub-object-attributes")))]
    inventory_info::scrub_info_exit(helpers::bpf_get_current_pid_tgid());
    // v081 nesting suppression: the exiting thread's NEST row goes
    // here, after the pinned owner/root prologue above (which never
    // returns) and before the leader check below. The kernel runs
    // this hook before the TID is reusable and no probe of the
    // exiting thread can fire after it, so a recycled TID always
    // starts outermost. Every thread, leader or not: rows are keyed
    // by pid_tgid.
    #[cfg(not(feature = "inventory-only"))]
    let _ = NEST.remove(&helpers::bpf_get_current_pid_tgid());
    let pid_tgid = helpers::bpf_get_current_pid_tgid();
    if pid_tgid as u32 != (pid_tgid >> 32) as u32 {
        return 0;
    }
    if let Some(scope) = scope_auth() {
        // 6.14 Option A: extensive mode replaces the bare leader-exit
        // record with the exit-time mapping summary (kind 7). Every
        // other capture keeps byte-identical kind 6; non-Detailed
        // objects never select kind 7 (their arm is compiled out).
        #[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
        let kind = if scope.flags & FLAG_TRACK_SHORT_LIVED != 0 {
            p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        } else {
            DISCOVERY_KIND_LEADER_EXIT
        };
        #[cfg(any(feature = "inventory-only", feature = "counter-broad"))]
        let kind = DISCOVERY_KIND_LEADER_EXIT;
        emit_lifecycle(kind, DISCOVERY_EXEC_UNKNOWN, scope, false);
    }
    0
}

fn cookie_of<C>(ctx: &C) -> u64
where
    C: aya_ebpf::EbpfContext,
{
    unsafe { helpers::bpf_get_attach_cookie(ctx.as_ptr()) }
}

#[cfg(not(feature = "inventory-only"))]
fn slot_of<C>(ctx: &C) -> u32
where
    C: aya_ebpf::EbpfContext,
{
    cookie_slot(cookie_of(ctx))
}

#[cfg(not(feature = "inventory-only"))]
fn semantics_of<C>(ctx: &C) -> SlotSemantics
where
    C: aya_ebpf::EbpfContext,
{
    DESCRIPTORS
        .get(cookie_descriptor(cookie_of(ctx)))
        .copied()
        .unwrap_or(SlotSemantics::COUNT_ONLY)
}

/// Whether the slot's count-only switch is set: a set cell narrows the
/// call to descriptor 0 even though the link cookie still names the
/// downgraded semantic descriptor. A missing cell or a failed lookup
/// reads as unset (fail open: an unreadable switch must never drop a
/// call). Counter/bank-proof objects carry no switch and always read
/// the cookie descriptor.
#[cfg(all(not(feature = "inventory-only"), not(feature = "counter-broad")))]
#[inline(always)]
fn slot_count_only(slot: u32) -> bool {
    SLOT_COUNT_ONLY.get(slot).copied().unwrap_or(0) != 0
}

#[cfg(all(not(feature = "inventory-only"), feature = "counter-broad"))]
#[inline(always)]
fn slot_count_only(_slot: u32) -> bool {
    false
}

/// The `SLOT_OBJECT` cell userspace recorded for this slot: the
/// dense provider-object id (`& SLOT_OBJECT_ID_MASK`), or
/// [`SLOT_OBJECT_UNKNOWN`] when unrecorded or unreadable (fail open:
/// an unknown object skips nesting checks and the entry counts
/// exactly as before suppression existed), with the tail-jump bit
/// (`SLOT_OBJECT_TAIL`: userspace verified the slot never executes
/// a return) beside the id. Read once per entry; `nest_entry` and
/// `NestState::on_entry` split it.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn slot_object_cell(slot: u32) -> u32 {
    SLOT_OBJECT
        .get(slot)
        .copied()
        .unwrap_or(SLOT_OBJECT_UNKNOWN)
}

/// The nesting identity of an entry (see `NestFrame::ret_sp`): the
/// stack pointer its own return probe will observe, one return
/// address (4 bytes for ILP32 tasks, 8 for LP64) above the entry's.
#[cfg(all(not(feature = "inventory-only"), bpf_target_arch = "aarch64"))]
#[inline(always)]
fn entry_ret_sp(ctx: &ProbeContext, layout: LinuxLayout) -> u32 {
    let word = if matches!(layout, LinuxLayout::Ilp32) { 4 } else { 8 };
    // SAFETY: the probe context's register snapshot.
    nest_ret_sp(regs_stack_pointer(ctx), word)
}

#[cfg(all(not(feature = "inventory-only"), not(bpf_target_arch = "aarch64")))]
#[inline(always)]
fn entry_ret_sp(ctx: &ProbeContext, layout: LinuxLayout) -> u32 {
    let word = if matches!(layout, LinuxLayout::Ilp32) { 4 } else { 8 };
    // SAFETY: the probe context's register snapshot.
    nest_ret_sp(unsafe { (*ctx.regs).rsp }, word)
}

/// The stack pointer this return probe observes: the nesting
/// identity its entry stored (see [`entry_ret_sp`]).
#[cfg(all(not(feature = "inventory-only"), bpf_target_arch = "aarch64"))]
#[inline(always)]
fn return_sp(ctx: &RetProbeContext) -> u32 {
    // SAFETY: the probe context's register snapshot.
    ret_regs_stack_pointer(ctx) as u32
}

#[cfg(all(not(feature = "inventory-only"), not(bpf_target_arch = "aarch64")))]
#[inline(always)]
fn return_sp(ctx: &RetProbeContext) -> u32 {
    // SAFETY: the probe context's register snapshot.
    unsafe { (*ctx.regs).rsp as u32 }
}

/// The effective length descriptor for a nesting-checked entry:
/// the cookie descriptor narrowed to 0 when the call carries no
/// length evidence (count-only switch, aggregate policy, or a
/// counter flavor). Factored out of `p11_entry_impl` so the entry
/// root keeps its observation order pin (`STATS` before any
/// aggregate-policy read in the root body).
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn nesting_entry_descriptor(descriptor: u32, count_only: bool, flags: u64) -> u32 {
    length_entry_descriptor(
        descriptor,
        count_only || flags & FLAG_POLICY_AGGREGATE != 0 || cfg!(feature = "counter-broad"),
    )
}

/// What a nesting-checked entry does. `Count` and `Untracked` run
/// the legacy path; `Suppress` returns early; `TailGap` counts the
/// entry (`STATS`) and opens no `START` (see
/// `nest_entry_keeps_start`). A tripped entry drained the thread row
/// first and then acts as `Untracked` (or `TailGap`).
#[cfg(not(feature = "inventory-only"))]
#[derive(PartialEq, Eq)]
enum NestEntryAction {
    Count,
    Suppress,
    Untracked,
    TailGap,
}

/// Count one suppressed firing at `slot`: the per-slot internal
/// total (`--count-internal-calls` renders it) plus the global
/// suppressed diagnostic. Both count every suppression, all flavors.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn nest_count_suppressed(slot: u32) {
    if let Some(cell) = INTERNAL.get_ptr_mut(slot) {
        counter_add(cell, 1);
    }
    bump_evidence(EVIDENCE_NEST_SUPPRESSED);
}

/// Decide one entry at `slot` (its `SLOT_OBJECT` cell
/// `object_cell`, object known) for this thread, invocation identity
/// `ret_sp` (see `entry_ret_sp`): count it, suppress it as
/// same-object internal (counting the firing for the option), or
/// count it untracked when the tracker is full (map or stack) or
/// the stuck-frame breaker trips (draining the row first). An
/// untracked tail-marked entry opens no `START` (`TailGap`).
/// `descriptor` is the EFFECTIVE length descriptor: callers narrow
/// it to 0 (`length_entry_descriptor`) for every entry carrying no
/// length evidence — count-only switched, aggregate, and all counter
/// flavors — so the kind stored on the frame is the effective
/// one. The kind never decides suppression (count-once is
/// unconditional). Outlined: the fresh row stays out of the entry
/// root frame. No identity is read: the exit hook deletes the row
/// before the TID is reusable, so no stale row can meet a recycled
/// thread.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn nest_entry(
    pid_tgid: u64,
    slot: u32,
    object_cell: u32,
    ret_sp: u32,
    descriptor: u32,
) -> NestEntryAction {
    // The entry link's effective length-descriptor kind (`0` when
    // the function carries no length trailer or this entry carries
    // no length evidence), stored on the frame as evidence (see
    // `NestState::on_entry`). Outlined with the consult: the entry
    // roots pass only the effective descriptor.
    let inner_kind = length_kind_for_descriptor(descriptor).unwrap_or(0);
    let verdict = match NEST.get_ptr_mut(&pid_tgid) {
        Some(row) => {
            // SAFETY: the live map row for this thread; mutated in
            // place, never copied to the stack.
            let state = unsafe { &mut *row };
            let verdict = state.on_entry(slot, object_cell, inner_kind, ret_sp);
            if verdict == NestEntryVerdict::Tripped {
                state.drain_tripped(slot, ret_sp);
            }
            verdict
        }
        None => {
            // No `NestState::default()` here: any optimizable
            // zeroing — a `Default` value, a loop, even
            // straight-line stores — lowers to a memset call, and
            // the counter-object checker cannot follow memset's
            // register-bounded byte loop (this path is reachable
            // from the bank roots). Unrolled volatile u32 stores
            // instead (the object_flow.rs idiom): all 136 bytes
            // are written, since `NEST.insert` copies the whole
            // value.
            let mut fresh_slot = core::mem::MaybeUninit::<NestState>::uninit();
            // SAFETY: `fresh_slot` is a live exclusive stack slot;
            // the 34 volatile stores initialize every byte before
            // any read, and `NestState` is all plain data.
            let fresh: &mut NestState = unsafe {
                let words = fresh_slot.as_mut_ptr().cast::<u32>();
                words.add(0).write_volatile(0);
                words.add(1).write_volatile(0);
                words.add(2).write_volatile(0);
                words.add(3).write_volatile(0);
                words.add(4).write_volatile(0);
                words.add(5).write_volatile(0);
                words.add(6).write_volatile(0);
                words.add(7).write_volatile(0);
                words.add(8).write_volatile(0);
                words.add(9).write_volatile(0);
                words.add(10).write_volatile(0);
                words.add(11).write_volatile(0);
                words.add(12).write_volatile(0);
                words.add(13).write_volatile(0);
                words.add(14).write_volatile(0);
                words.add(15).write_volatile(0);
                words.add(16).write_volatile(0);
                words.add(17).write_volatile(0);
                words.add(18).write_volatile(0);
                words.add(19).write_volatile(0);
                words.add(20).write_volatile(0);
                words.add(21).write_volatile(0);
                words.add(22).write_volatile(0);
                words.add(23).write_volatile(0);
                words.add(24).write_volatile(0);
                words.add(25).write_volatile(0);
                words.add(26).write_volatile(0);
                words.add(27).write_volatile(0);
                words.add(28).write_volatile(0);
                words.add(29).write_volatile(0);
                words.add(30).write_volatile(0);
                words.add(31).write_volatile(0);
                words.add(32).write_volatile(0);
                words.add(33).write_volatile(0);
                &mut *fresh_slot.as_mut_ptr()
            };
            // A fresh row cannot trip (nothing stuck in it), so no
            // drain is owed here; a refused insert tracks nothing.
            let verdict = fresh.on_entry(slot, object_cell, inner_kind, ret_sp);
            if NEST.insert(&pid_tgid, fresh, 0).is_err() {
                NestEntryVerdict::Untracked
            } else {
                verdict
            }
        }
    };
    match verdict {
        NestEntryVerdict::Count => NestEntryAction::Count,
        NestEntryVerdict::Suppress => {
            nest_count_suppressed(slot);
            NestEntryAction::Suppress
        }
        NestEntryVerdict::Untracked | NestEntryVerdict::Tripped => {
            bump_evidence(EVIDENCE_NEST_UNTRACKED);
            if nest_entry_keeps_start(verdict, object_cell) {
                NestEntryAction::Untracked
            } else {
                NestEntryAction::TailGap
            }
        }
    }
}

/// What a nesting-checked return does. `Silent` leaves immediately;
/// `Complete` runs the legacy return crediting the given slot (the
/// returning slot itself, or the app-called wrapper a tail-jump
/// cascade completed); `Legacy` runs the legacy return with the
/// context slot untouched.
#[cfg(not(feature = "inventory-only"))]
enum NestReturnAction {
    Silent,
    Complete(u32),
    Legacy,
}

/// Pop one return at `slot` observing stack pointer `ret_sp` (see
/// `return_sp`) for this thread, running the tail-jump cascade past
/// suppressed pops.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn nest_return(pid_tgid: u64, slot: u32, ret_sp: u32) -> NestReturnAction {
    let Some(row) = NEST.get_ptr_mut(&pid_tgid) else {
        return NestReturnAction::Legacy;
    };
    // SAFETY: the live map row for this thread; mutated in place.
    let state = unsafe { &mut *row };
    let mut verdict = NestReturnVerdict::Legacy;
    nest_on_return(&mut verdict, state, slot, ret_sp);
    let verdict = match verdict {
        NestReturnVerdict::Silent => NestReturnAction::Silent,
        NestReturnVerdict::Complete(credit) => NestReturnAction::Complete(credit),
        NestReturnVerdict::Legacy => NestReturnAction::Legacy,
    };
    if state.is_empty() {
        let _ = NEST.remove(&pid_tgid);
    }
    verdict
}

/// Decode allowlisted `CK_MECHANISM` parameters for `shape` at `pmech`,
/// writing the result into `output.p0/p1/p2`. Anything unexpected —
/// an `ulParameterLen` that matches no known layout, null `pParameter`, or
/// any failed read — leaves `p0/p1/p2` untouched (they are already zeroed by
/// the caller): partial decodes are never emitted, and an unrecognized length
/// is never guessed at. The return value is the decoded shape, `shape::NONE`
/// when no exact supported parameter layout applies, or
/// `PARAMS_DECODE_FAILURE` when a required read or boundary check fails.
///
/// PKCS#11 has two incompatible `CK_GCM_PARAMS` layouts in the wild: the
/// legacy v2.20 one (five target words) and the current v2.40/OASIS one (six
/// target words, which inserts `ulIvBits`). Reusing the legacy offsets against
/// a modern struct — as this function
/// used to, guarding only `ulParameterLen >= 40` — reads `CK_GCM_PARAMS.pAAD`
/// (a userspace pointer) into what the caller believes is `ulAADLen`. The
/// match below is deliberately an *exact* length match per layout, never
/// `>=`: a length that fits neither known layout means the field offsets
/// are unknown, and guessing is exactly what caused that disclosure.
///
/// Reads exactly two `CK_MECHANISM` fields (`ulParameterLen` at word 2,
/// `pParameter` at word 1) plus three shape-specific target-width scalars at
/// fixed offsets from `pParameter`. For GCM, `pIv`/`pAAD` — pointers, at
/// offset 0 always and offset 16 or 24 depending on layout — are never
/// read; only the three length/count scalars are.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[repr(C)]
struct ParamsOutput {
    p0: u64,
    p1: u64,
    p2: u64,
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
const PARAMS_DECODE_FAILURE: u32 = u32::MAX;

#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: [(); 24] = [(); core::mem::size_of::<ParamsOutput>()];
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::align_of::<ParamsOutput>() == core::mem::align_of::<u64>());
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(ParamsOutput, p0) == 0);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(ParamsOutput, p1) == 8);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(ParamsOutput, p2) == 16);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () =
    assert!(core::mem::offset_of!(CallStart, p1) == core::mem::offset_of!(CallStart, p0) + 8);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () =
    assert!(core::mem::offset_of!(CallStart, p2) == core::mem::offset_of!(CallStart, p0) + 16);

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[unsafe(no_mangle)]
#[inline(never)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn p11_decode_params(
    pmech: u64,
    sh: u32,
    word_bytes: u32,
    output: *mut ParamsOutput,
) -> u32 {
    if output.is_null() {
        return PARAMS_DECODE_FAILURE;
    }
    let is_ilp32 = match word_bytes {
        4 => true,
        8 => false,
        _ => return PARAMS_DECODE_FAILURE,
    };
    // SAFETY: null was rejected above; the caller owns this contiguous
    // three-word output region for the duration of the global function call.
    let output = unsafe { &mut *output };
    if is_ilp32 {
        decode_params_impl::<true>(pmech, sh, output)
    } else {
        decode_params_impl::<false>(pmech, sh, output)
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(never)]
fn decode_params_impl<const IS_ILP32: bool>(pmech: u64, sh: u32, output: &mut ParamsOutput) -> u32 {
    let layout = if IS_ILP32 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    let width = layout.word_bytes() as u64;
    // CK_MECHANISM.ulParameterLen is the third target word. Read
    // first: which offsets (if any) apply depends on it.
    let Some(param_len_addr) = pmech.checked_add(width * 2) else {
        return PARAMS_DECODE_FAILURE;
    };
    let Ok(param_len) = read_word(param_len_addr, layout) else {
        return PARAMS_DECODE_FAILURE;
    };
    let (o0, o1, o2, out_shape) = match (sh, param_len) {
        // CK_RSA_PKCS_PSS_PARAMS { hashAlg, mgf, sLen }.
        (shape::RSA_PKCS_PSS, len) if len == width * 3 => {
            (0, width, width * 2, shape::RSA_PKCS_PSS)
        }
        // CK_GCM_PARAMS, legacy v2.20 layout (20/40 bytes):
        // { pIv, ulIvLen, pAAD, ulAADLen, ulTagBits }.
        (shape::GCM, len) if len == width * 5 => (width, width * 3, width * 4, shape::GCM_V220),
        // CK_GCM_PARAMS, v2.40/OASIS layout (24/48 bytes):
        // { pIv, ulIvLen, ulIvBits, pAAD, ulAADLen, ulTagBits }.
        (shape::GCM, len) if len == width * 6 => (width, width * 4, width * 5, shape::GCM_V240),
        _ => return shape::NONE,
    };
    // CK_MECHANISM.pParameter is the second target word.
    let Some(pparam_addr) = pmech.checked_add(width) else {
        return PARAMS_DECODE_FAILURE;
    };
    let Ok(pparam) = read_word(pparam_addr, layout) else {
        return PARAMS_DECODE_FAILURE;
    };
    if pparam == 0 {
        return shape::NONE;
    }
    let (Some(a0), Some(a1), Some(a2)) = (
        pparam.checked_add(o0),
        pparam.checked_add(o1),
        pparam.checked_add(o2),
    ) else {
        return PARAMS_DECODE_FAILURE;
    };
    let r0 = read_word(a0, layout);
    let r1 = read_word(a1, layout);
    let r2 = read_word(a2, layout);
    if let (Ok(a), Ok(b), Ok(c)) = (r0, r1, r2) {
        output.p0 = a;
        output.p1 = b;
        output.p2 = c;
        out_shape
    } else {
        PARAMS_DECODE_FAILURE
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[repr(C)]
struct TemplateOutput {
    types: [u64; MAX_ATTRS],
    count: u32,
    total: u32,
    bools: u32,
    seen: u32,
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
const TEMPLATE_WALK_FAILURE: u32 = 1;

#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::size_of::<TemplateOutput>() == 80);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::align_of::<TemplateOutput>() == core::mem::align_of::<u64>());
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, types) == 0);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, count) == 64);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, total) == 68);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, bools) == 72);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(TemplateOutput, seen) == 76);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_types) == 96);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_count) == 160);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_total) == 164);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools) == 168);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools_seen) == 172);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_types1) == 176);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_count1) == 240);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_total1) == 244);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools1) == 248);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, attr_bools_seen1) == 252);
#[cfg(feature = "unsafe-unvalidated-metadata")]
const _: () = assert!(core::mem::offset_of!(CallStart, capture) == 256);

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[unsafe(no_mangle)]
#[inline(never)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn p11_walk_template(
    ptemplate: u64,
    count: u64,
    word_bytes: u32,
    output: *mut TemplateOutput,
) -> u32 {
    if output.is_null() {
        return TEMPLATE_WALK_FAILURE;
    }
    let is_ilp32 = match word_bytes {
        4 => true,
        8 => false,
        _ => return TEMPLATE_WALK_FAILURE,
    };
    // SAFETY: null was rejected above. The caller owns exactly one contiguous
    // template-output region for the duration of this global call.
    let output = unsafe { &mut *output };
    if is_ilp32 {
        walk_template_impl::<true>(ptemplate, count, output)
    } else {
        walk_template_impl::<false>(ptemplate, count, output)
    }
}

/// The types-only walk behind the same global boundary as
/// [`p11_walk_template`]: attribute *types* only, never values, written into
/// the caller's template-output region. A separate global rather than a mode
/// flag, so the full walker's verification is untouched. Older verifiers
/// verify a global once; the previous direct local calls made the types entry
/// program re-explore the walk per caller state and exceed the 1,000,000
/// instruction budget on Ubuntu 5.15.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[unsafe(no_mangle)]
#[inline(never)]
#[allow(private_interfaces)]
pub unsafe extern "C" fn p11_walk_template_types(
    ptemplate: u64,
    count: u64,
    word_bytes: u32,
    output: *mut TemplateOutput,
) -> u32 {
    if output.is_null() {
        return TEMPLATE_WALK_FAILURE;
    }
    let is_ilp32 = match word_bytes {
        4 => true,
        8 => false,
        _ => return TEMPLATE_WALK_FAILURE,
    };
    // SAFETY: null was rejected above. The caller owns exactly one contiguous
    // template-output region for the duration of this global call.
    let output = unsafe { &mut *output };
    if is_ilp32 {
        walk_template_types::<true>(ptemplate, count, output)
    } else {
        walk_template_types::<false>(ptemplate, count, output)
    }
}

/// Walk at most `MAX_ATTRS` entries of `pTemplate`, recording each entry's
/// *type* only into `output.types` — `pValue` is never read except for
/// the policy-boolean allowlist under the `ulValueLen == 1` gate below.
/// `output.total` is always set from `count`, so a template longer than the
/// cap (or one abandoned early by a read failure) stays visible as
/// truncation evidence rather than being silently trimmed.
///
/// The loop bound is the constant `MAX_ATTRS`, not `count`, so the
/// verifier can prove termination; the `i >= count` check inside just
/// stops early for shorter templates. Any read failure for an entry —
/// including a bad `pTemplate` itself — stops the walk immediately;
/// entries already captured are kept, nothing is skipped ahead or guessed.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(always)]
fn walk_template<const TYPES_ONLY: bool, const SECOND: bool>(
    ptemplate: u64,
    count: u64,
    layout: LinuxLayout,
    start: &mut CallStart,
) {
    const {
        assert!(!TYPES_ONLY || !SECOND);
    }
    if TYPES_ONLY {
        // The types-only entry program reaches the walk through its own
        // global, exactly like the full walk below: the layout dispatch lives
        // inside the global, which older verifiers explore once.
        let output = unsafe {
            (start as *mut CallStart)
                .cast::<u8>()
                .add(core::mem::offset_of!(CallStart, attr_types))
                .cast::<TemplateOutput>()
        };
        let status = unsafe {
            p11_walk_template_types(ptemplate, count, layout.word_bytes() as u32, output)
        };
        if status != 0 {
            capture_failure(start);
        }
        return;
    }
    let offset = if SECOND {
        core::mem::offset_of!(CallStart, attr_types1)
    } else {
        core::mem::offset_of!(CallStart, attr_types)
    };
    let output = unsafe {
        (start as *mut CallStart)
            .cast::<u8>()
            .add(offset)
            .cast::<TemplateOutput>()
    };
    let status = unsafe { p11_walk_template(ptemplate, count, layout.word_bytes() as u32, output) };
    if status != 0 {
        capture_failure(start);
    }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(never)]
fn walk_template_types<const IS_ILP32: bool>(
    ptemplate: u64,
    count: u64,
    output: &mut TemplateOutput,
) -> u32 {
    let layout = if IS_ILP32 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    let total = count.min(u32::MAX as u64) as u32;
    output.total = total;
    for i in 0..MAX_ATTRS {
        if (i as u64) >= count {
            break;
        }
        let width = layout.word_bytes() as u64;
        let Some(base) = ptemplate.checked_add((i as u64) * width * 3) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let Ok(attr_type) = read_word(base, layout) else {
            return TEMPLATE_WALK_FAILURE;
        };
        output.types[i] = attr_type;
        output.count += 1;
    }
    0
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(never)]
fn walk_template_impl<const IS_ILP32: bool>(
    ptemplate: u64,
    count: u64,
    output: &mut TemplateOutput,
) -> u32 {
    let layout = if IS_ILP32 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    let total = count.min(u32::MAX as u64) as u32;
    output.total = total;
    for i in 0..MAX_ATTRS {
        if (i as u64) >= count {
            break;
        }
        // CK_ATTRIBUTE { CK_ATTRIBUTE_TYPE type; CK_VOID_PTR pValue;
        // CK_ULONG ulValueLen; } — three target words. `type` is read first and is
        // the only field ever read for a non-allowlisted attribute.
        let width = layout.word_bytes() as u64;
        let Some(base) = ptemplate.checked_add((i as u64) * width * 3) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let Ok(t) = read_word(base, layout) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let attr_type = t;
        output.types[i] = attr_type;
        output.count += 1;

        // Policy-boolean allowlist only: read ulValueLen (word 2) next,
        // and only when it is exactly 1 read the single CK_BBOOL byte at
        // pValue (word 1). This length gate is load-bearing: it is what
        // keeps a CKA_VALUE or CKA_LABEL from ever being read even if a
        // type were mis-listed on the allowlist. Type checked first, then
        // length, then the single byte — in that order, always.
        // CK_ATTRIBUTE_TYPE is full-width on LP64 and remains so in the
        // event. Only standard low-width values can enter the boolean
        // allowlist; a vendor type with matching low bits must not alias it.
        if attr_type > u32::MAX as u64 {
            continue;
        }
        let bool_type = attr_type as u32;
        let Some(mask) = (unsafe { ATTR_BOOL_BITS.get(&bool_type) }).copied() else {
            continue;
        };
        // Read the two remaining CK_ATTRIBUTE fields together only after
        // the type allowlist matched. This preserves the privacy order while
        // keeping the verifier from exploring two independent read failures.
        let Some(value_addr) = base.checked_add(width) else {
            return TEMPLATE_WALK_FAILURE;
        };
        let Ok([pvalue, len]) = read_word_pair(value_addr, layout) else {
            return TEMPLATE_WALK_FAILURE;
        };
        if len != 1 {
            continue;
        }
        let Ok(b) = (unsafe { helpers::bpf_probe_read_user(pvalue as *const u8) }) else {
            return TEMPLATE_WALK_FAILURE;
        };
        output.seen |= mask;
        if b != 0 {
            output.bools |= mask;
        }
    }
    0
}

// Always inlined: a 16-byte `Result` return must never cross a BPF
// subprogram boundary (the 7.4 verifier rejects the caller-stack
// out-pointer in R2). The `subprog_return_shape` test enforces this.
// The per-architecture bodies are split whole so the x86 object
// code is the base text verbatim. Both keep explicit cases 0..=6
// only (privacy allowlist v1): arg 7 arrives through its dedicated
// guarded accessor (never an `arg_u64` case), and arguments 8+
// have no modeled descriptor, so they refuse.
#[cfg(not(bpf_target_arch = "aarch64"))]
#[inline(always)]
fn arg_u64(ctx: &ProbeContext, index: u8, layout: LinuxLayout) -> Result<u64, ()> {
    if layout == LinuxLayout::Ilp32 {
        let rsp = unsafe { (*ctx.regs).rsp as u64 };
        let value = p11_read_ia32_arg(rsp, index as u32);
        return (value <= u32::MAX as u64).then_some(value).ok_or(());
    }
    match index {
        // Keep every register index a compile-time constant. A dynamic
        // `ctx.arg(index)` becomes variable pointer arithmetic on pt_regs,
        // which the kernel verifier correctly rejects.
        0 => ctx.arg::<u64>(0).ok_or(()),
        1 => ctx.arg::<u64>(1).ok_or(()),
        2 => ctx.arg::<u64>(2).ok_or(()),
        3 => ctx.arg::<u64>(3).ok_or(()),
        4 => ctx.arg::<u64>(4).ok_or(()),
        5 => ctx.arg::<u64>(5).ok_or(()),
        6 => {
            let rsp = unsafe { (*ctx.regs).rsp as u64 };
            let address = target_stack_arg_address(rsp, index, layout).ok_or(())?;
            read_word(address, layout)
        }
        _ => Err(()),
    }
}

/// One AAPCS64 argument register, read at its fixed offset from the
/// unmodified ctx pointer (the `regs` base). The separate noinline
/// subprogram per register is load-bearing: an inlined switch of
/// `ctx.arg::<u64>(n)` cases lets LLVM merge the per-case loads into
/// one shared tail that dereferences a ctx copy already bumped by
/// the case offset, which the kernel verifier rejects
/// ("dereference of modified ctx ptr"). A generic const-index
/// helper is inlined despite `#[inline(never)]`, so each register
/// is its own exported subprogram with a single fixed-offset load,
/// like `p11_read_ia32_arg` below.
macro_rules! aarch64_arg_register {
    ($name:ident, $index:expr) => {
        #[cfg(bpf_target_arch = "aarch64")]
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub extern "C" fn $name(regs: *mut aya_ebpf::bindings::pt_regs) -> u64 {
            unsafe { (*regs).regs[$index] }
        }
    };
}
aarch64_arg_register!(p11_aarch64_arg_register0, 0);
aarch64_arg_register!(p11_aarch64_arg_register1, 1);
aarch64_arg_register!(p11_aarch64_arg_register2, 2);
aarch64_arg_register!(p11_aarch64_arg_register3, 3);
aarch64_arg_register!(p11_aarch64_arg_register4, 4);
aarch64_arg_register!(p11_aarch64_arg_register5, 5);
aarch64_arg_register!(p11_aarch64_arg_register6, 6);
aarch64_arg_register!(p11_aarch64_arg_register7, 7);

/// The AAPCS64 arg-7 register (`x7`), for result retention only.
/// Deliberately not an `arg_u64` case: arg 7 is a result pointer
/// resolved by the retention readers (mirroring the SysV stack-cell
/// readers), never a descriptor-requested fetched argument. Callers
/// gate on `descriptor_takes_arg7_result` first and read only inside
/// the final allowed branch (controller ruling 2026-12-20); no
/// eager evaluation, no helper-argument passing.
#[cfg(all(not(feature = "inventory-only"), bpf_target_arch = "aarch64"))]
#[inline(always)]
fn arg7_register_value(ctx: &ProbeContext) -> Option<u64> {
    Some(unsafe { p11_aarch64_arg_register7(ctx.regs) })
}

/// Arg-7 result value for pair/unwrap retention on AAPCS64: the
/// pointer arrives in `x7`. (SysV retains through the stack-cell
/// read inlined in `object_entry_results`, unchanged from base.)
/// A descriptor that does not take arg 7 refuses (`None`).
#[cfg(all(not(feature = "inventory-only"), bpf_target_arch = "aarch64"))]
#[inline(always)]
fn result_arg7_value(
    ctx: &ProbeContext,
    row: &ObjectDescriptorWire,
    _layout: LinuxLayout,
) -> Option<u64> {
    if !descriptor_takes_arg7_result(row) {
        return None;
    }
    arg7_register_value(ctx)
}

#[cfg(bpf_target_arch = "aarch64")]
#[inline(always)]
fn arg_u64(ctx: &ProbeContext, index: u8, layout: LinuxLayout) -> Result<u64, ()> {
    if layout == LinuxLayout::Ilp32 {
        // Unreachable: the manifest gate refuses 32-bit compat
        // admission on AArch64, so no probe ever carries Ilp32
        // here. Fail closed rather than reading an ia32 stack.
        return Err(());
    }
    match index {
        // Keep every register index a compile-time constant (see the
        // SysV body). AAPCS64 passes args 0..=6 in registers. Each
        // case calls its own fixed-offset reader (see above): never
        // `ctx.arg(n)`, whose inlined cases merge into a modified-ctx
        // dereference.
        0 => Ok(unsafe { p11_aarch64_arg_register0(ctx.regs) }),
        1 => Ok(unsafe { p11_aarch64_arg_register1(ctx.regs) }),
        2 => Ok(unsafe { p11_aarch64_arg_register2(ctx.regs) }),
        3 => Ok(unsafe { p11_aarch64_arg_register3(ctx.regs) }),
        4 => Ok(unsafe { p11_aarch64_arg_register4(ctx.regs) }),
        5 => Ok(unsafe { p11_aarch64_arg_register5(ctx.regs) }),
        6 => Ok(unsafe { p11_aarch64_arg_register6(ctx.regs) }),
        _ => Err(()),
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn p11_read_ia32_arg(stack_pointer: u64, index: u32) -> u64 {
    read_ia32_arg_with(stack_pointer, index, |address| unsafe {
        helpers::bpf_probe_read_user(address as *const u32).map_err(|_| ())
    })
}

// Request-cell global boundary: the complete one-slot selector/header/alias/
// stable-read sequence is verified once, outside the root's eight-slot loop.
// Five scalars in and finite packed facts out; the caller owns publication.
// Neither a map row, reservation, target word nor reader pointer crosses.
#[cfg(not(feature = "inventory-only"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn p11_request_cell(
    base: u64,
    count: u64,
    tag: u64,
    peer_base: u64,
    peer_count: u64,
) -> u64 {
    let Some((_, layout, _)) = decode_request_cell_tag(tag) else {
        return request_cell_poison();
    };
    match layout {
        LinuxLayout::Lp64 => request_cell_packed(
            base,
            count,
            tag,
            peer_base,
            peer_count,
            &mut BpfReader,
            &mut |address, buf| read_bytes_user(address, buf, LinuxLayout::Lp64),
        ),
        LinuxLayout::Ilp32 => request_cell_packed(
            base,
            count,
            tag,
            peer_base,
            peer_count,
            &mut BpfReader,
            &mut |address, buf| read_bytes_user(address, buf, LinuxLayout::Ilp32),
        ),
    }
}

// Stable-cell global boundary (E1a): classify one authorized value plus its
// header recheck behind a scalar-only subprogram the verifier explores once
// instead of once per capture-loop call-site state. Five scalar arguments in,
// one packed scalar out; the root reservation stays local (the caller
// publishes the unpacked facts). Reads, order, and failure priority are the
// shared `stable_cell_core` sequence with BPF-local readers bound inside.
#[cfg(not(feature = "inventory-only"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn p11_stable_cell(
    base: u64,
    index: u64,
    kind_layout: u64,
    ptr: u64,
    len: u64,
) -> u64 {
    let Some((kind, layout)) = decode_stable_kind_layout(kind_layout) else {
        return stable_cell_poison();
    };
    let (status, value, write_value, contrib) = stable_cell_core(
        base,
        index,
        kind,
        ptr,
        len,
        layout,
        &mut BpfReader,
        &mut |address, buf| read_bytes_user(address, buf, layout),
    );
    pack_stable_cell(status, value, write_value, contrib)
}

// Neighbor-rescan global boundary (E1b): the per-value bounded header rescan
// as a scalar-only subprogram the verifier explores once instead of once per
// entry-loop call-site state. Five scalar arguments in (the skip index shares
// its argument with the layout tag), one packed scalar out; no reads are
// dropped, added, or reordered (the shared `alias_scan_core` sequence with a
// BPF-local reader bound inside).
#[cfg(not(feature = "inventory-only"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn p11_alias_scan(base: u64, count: u64, skip_tag: u64, ptr: u64, len: u64) -> u64 {
    let (skip, layout) = decode_alias_skip_layout(skip_tag);
    // Bind the word width before the loop so its W/2W/3W address facts do
    // not each occupy a spill slot across the selected header reads.
    let (alias, flags) = match layout {
        LinuxLayout::Lp64 => alias_scan_core(
            base,
            count,
            skip,
            ptr,
            len,
            LinuxLayout::Lp64,
            &mut BpfReader,
        ),
        LinuxLayout::Ilp32 => alias_scan_core(
            base,
            count,
            skip,
            ptr,
            len,
            LinuxLayout::Ilp32,
            &mut BpfReader,
        ),
    };
    pack_alias_scan(alias, flags)
}

// Retained-capacity global boundary (E1c): the return loop's per-neighbor
// span check as a pure scalar subprogram the verifier explores once. Five
// scalar arguments in (the layout crosses as its word width), one scalar
// verdict out; no helper calls inside.
#[cfg(not(feature = "inventory-only"))]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn p11_alias_capacity(
    ptr: u64,
    len: u64,
    other_ptr: u64,
    other_cap: u64,
    wb: u64,
) -> u64 {
    let Some(layout) = decode_alias_capacity_layout(wb) else {
        return 0;
    };
    u64::from(alias_capacity_core(ptr, len, other_ptr, other_cap, layout))
}

#[cfg(not(feature = "inventory-only"))]
fn capture_failure(start: &mut CallStart) {
    start.capture |= capture::ARG_READ_FAILURE;
    bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
}

// Always inlined: a 16-byte `Option` return must never cross a BPF
// subprogram boundary (see `arg_u64`).
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn capture_scalar(
    ctx: &ProbeContext,
    index: u8,
    layout: LinuxLayout,
    start: &mut CallStart,
) -> Option<u64> {
    if index == ARG_NONE {
        return None;
    }
    match arg_u64(ctx, index, layout) {
        Ok(value) => Some(value),
        Err(()) => {
            capture_failure(start);
            None
        }
    }
}

const _: [(); 32] = [(); core::mem::size_of::<FunctionNameKey>()];
const _: () = assert!(core::mem::align_of::<FunctionNameKey>() >= 4);

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn zero_function_name_key(key: &mut MaybeUninit<FunctionNameKey>) {
    let words = key.as_mut_ptr().cast::<u32>();
    unsafe {
        // ASYNC_KEY_INITIALIZER_BEGIN
        core::ptr::write_volatile(words.add(0), 0u32);
        core::ptr::write_volatile(words.add(1), 0u32);
        core::ptr::write_volatile(words.add(2), 0u32);
        core::ptr::write_volatile(words.add(3), 0u32);
        core::ptr::write_volatile(words.add(4), 0u32);
        core::ptr::write_volatile(words.add(5), 0u32);
        core::ptr::write_volatile(words.add(6), 0u32);
        core::ptr::write_volatile(words.add(7), 0u32);
        // ASYNC_KEY_INITIALIZER_END
    }
}

#[cfg(not(feature = "inventory-only"))]
fn capture_async_target(pointer: u64, start: &mut CallStart) {
    if pointer == 0 {
        capture_failure(start);
        return;
    }
    // One helper call bounds and NUL-terminates the snapshot. `MaybeUninit`
    // avoids a verifier-expensive 29-byte memset. Only the bytes covered by
    // the helper's returned length are read below.
    let mut name = MaybeUninit::<[u8; FUNCTION_NAME_MAX_BYTES + 2]>::uninit();
    let read = unsafe {
        helpers::generated::bpf_probe_read_user_str(
            name.as_mut_ptr().cast(),
            (FUNCTION_NAME_MAX_BYTES + 2) as u32,
            pointer as *const core::ffi::c_void,
        )
    };
    if read <= 0 || read > (FUNCTION_NAME_MAX_BYTES + 1) as _ {
        capture_failure(start);
        return;
    }
    let len = (read - 1) as usize;
    let name = name.as_ptr().cast::<u8>();
    let mut key_storage = MaybeUninit::<FunctionNameKey>::uninit();
    zero_function_name_key(&mut key_storage);
    // SAFETY: zero_function_name_key initialized every byte of the key.
    let key = unsafe { key_storage.assume_init_mut() };
    key.len = len as u32;
    // Keep every condition and address offset constant. Volatile accesses
    // prevent LLVM from recovering a variable-length memcpy, while each
    // source byte remains guarded by the helper-initialized `len`.
    macro_rules! copy_name_byte {
        ($offset:literal) => {
            if $offset < len {
                let byte = unsafe { core::ptr::read_volatile(name.add($offset)) };
                unsafe {
                    core::ptr::write_volatile(key.bytes.as_mut_ptr().add($offset), byte);
                }
            }
        };
    }
    copy_name_byte!(0);
    copy_name_byte!(1);
    copy_name_byte!(2);
    copy_name_byte!(3);
    copy_name_byte!(4);
    copy_name_byte!(5);
    copy_name_byte!(6);
    copy_name_byte!(7);
    copy_name_byte!(8);
    copy_name_byte!(9);
    copy_name_byte!(10);
    copy_name_byte!(11);
    copy_name_byte!(12);
    copy_name_byte!(13);
    copy_name_byte!(14);
    copy_name_byte!(15);
    copy_name_byte!(16);
    copy_name_byte!(17);
    copy_name_byte!(18);
    copy_name_byte!(19);
    copy_name_byte!(20);
    copy_name_byte!(21);
    copy_name_byte!(22);
    copy_name_byte!(23);
    copy_name_byte!(24);
    copy_name_byte!(25);
    copy_name_byte!(26);
    match unsafe { ASYNC_FUNCTIONS.get(key) }.copied() {
        Some(id) => start.target_function = id,
        None => capture_failure(start),
    }
}

#[cfg(not(feature = "inventory-only"))]
const ENTRY_ABI_MIXED: u8 = 0;
#[cfg(not(feature = "inventory-only"))]
const ENTRY_ABI_LP64: u8 = 1;
#[cfg(not(feature = "inventory-only"))]
const ENTRY_ABI_ILP32: u8 = 2;

#[cfg(not(feature = "inventory-only"))]
#[cfg(not(p11scope_journal_roots))]
#[uprobe]
pub fn p11_entry(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    #[cfg(not(feature = "unsafe-unvalidated-metadata"))]
    let rc = p11_entry_impl::<0, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut());
    #[cfg(feature = "unsafe-unvalidated-metadata")]
    let rc = p11_entry_impl::<0, ENTRY_ABI_LP64, false>(ctx, core::ptr::null_mut());
    stop_gate_leave();
    rc
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[uprobe]
pub fn p11_entry_ia32(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = p11_entry_impl::<0, ENTRY_ABI_ILP32, false>(ctx, core::ptr::null_mut());
    stop_gate_leave();
    rc
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[uprobe]
pub fn p11_entry_template(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = p11_entry_impl::<1, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut());
    stop_gate_leave();
    rc
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[uprobe]
pub fn p11_entry_template_types(ctx: ProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = p11_entry_impl::<2, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut());
    stop_gate_leave();
    rc
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[uprobe]
pub fn p11_entry_template_pair(ctx: ProbeContext) -> u32 {
    // Admission is carried across the tail call: a successful tail call
    // never returns here, so no leave runs before it; the continuation
    // releases the carried admission, and fall-through leaves below.
    if !stop_gate_enter() {
        return 0;
    }
    let rc = p11_entry_impl::<3, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut());
    stop_gate_leave();
    rc
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[uprobe]
pub fn p11_entry_template_second(ctx: ProbeContext) -> u32 {
    // This continuation loads with its caller's expected attach type (multi
    // under the multi backend), so its opt-out goes through STACK_GUARD, not
    // TAIL_CALLS. The opt-out is still required: a tail-called program runs
    // its own prologue in the same preemptible uprobe context, so without a
    // tail call of its own it would take the shared per-CPU private stack.
    keep_endpoint_stack(&ctx);
    // Carried admission: the pair program entered before the tail call and
    // did not leave, so this continuation must not re-check the gate. It
    // releases the carried admission on every exit instead.
    let rc = p11_entry_template_second_impl(ctx);
    stop_gate_leave();
    rc
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(always)]
fn p11_entry_template_second_impl(ctx: ProbeContext) -> u32 {
    let slot = slot_of(&ctx);
    let Some(flags) = scope_flags() else {
        // H8-D birth marker: a watched call outside the scope dirties
        // the leader row, so a later exec cannot claim an uncaptured
        // prefix as born.
        #[cfg(p11scope_birth_marker)]
        #[cfg(not(feature = "counter-broad"))]
        unsafe {
            p11_instance_scope_gap();
        }
        return 0;
    };
    if slot >= MAX_SLOTS || flags & FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA == 0 {
        return 0;
    }
    let key = StartKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        slot,
        _pad: 0,
    };
    let Some(layout) = probe_layout(&ctx) else {
        owned_start_discard(&key);
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let Some(start) = owned_start_mut(&key) else {
        bump_evidence(EVIDENCE_TEMPLATE_TAIL_FAILURES);
        return 0;
    };
    // SAFETY: START owns this per-thread/per-slot value until the return
    // probe removes it; the primary entry program has already inserted it.
    let start = unsafe { &mut *start };
    // In-place downgrade (A′): the pair continuation narrows with the
    // bit the pair entry stored in START, never a re-read, so a flip
    // between the pair's read and this one cannot split the call.
    // The unsafe-decoder refusal in downgrade_in_place stays as
    // defense in depth.
    let semantics = if capture::switched_at_entry(start.capture) {
        SlotSemantics::COUNT_ONLY
    } else {
        semantics_of(&ctx)
    };
    if let Some(template) = capture_scalar(&ctx, semantics.template1_arg, layout, start) {
        if let Some(count) = capture_scalar(&ctx, semantics.template_count1_arg, layout, start) {
            walk_template::<false, true>(template, count, layout, start);
        }
    }
    0
}

unsafe extern "C" {
    fn p11_exec_dumpability() -> u32;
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

// All pairing map access is mediated by the native current-task owner. These
// thin wrappers retain the existing callers' success/failure behavior.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn owned_start_get(key: &StartKey) -> Option<&'static CallStart> {
    unsafe { p11_owner_start_get(key, 0).as_ref() }
}

#[cfg(feature = "unsafe-unvalidated-metadata")]
#[inline(always)]
fn owned_start_mut(key: &StartKey) -> Option<*mut CallStart> {
    let pointer = unsafe { p11_owner_start_get(key, 1) };
    (!pointer.is_null()).then_some(pointer)
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn owned_start_remove(key: &StartKey, required: bool) -> Result<(), ()> {
    (unsafe { p11_owner_start_remove(key, u32::from(required)) } == 0)
        .then_some(())
        .ok_or(())
}

// Raw removal result for terminal drains: 0 retired, -2 healthy absence,
// anything else a custody failure the caller must fault on.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn owned_start_remove_rc(key: &StartKey, required: bool) -> i64 {
    unsafe { p11_owner_start_remove(key, u32::from(required)) }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn start_remove_rc_for<const JOURNAL: bool>(key: &StartKey, required: bool, reason: u32) -> i64 {
    #[cfg(p11scope_journal_roots)]
    if JOURNAL {
        return journal_roots::program::remove(key, required, reason);
    }
    let _ = reason;
    owned_start_remove_rc(key, required)
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn start_remove_for<const JOURNAL: bool>(
    key: &StartKey,
    required: bool,
    reason: u32,
) -> Result<(), ()> {
    (start_remove_rc_for::<JOURNAL>(key, required, reason) == 0)
        .then_some(())
        .ok_or(())
}

// Required-object marker for this attachment cookie: the frozen descriptor
// row must be an exact non-NONE object row for the attached descriptor,
// else the call stays ordinary. Mirrors object_wire::validate_start_marker.
// Out of line on purpose: entry has no frame to spare, and this helper
// only makes map-helper calls (which consume no BPF frame), so its level
// costs the chain a single rounding quantum.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_marker_for(cookie: u64) -> u64 {
    let descriptor = cookie_descriptor(cookie);
    if descriptor == 0 || descriptor >= MAX_DESCRIPTORS {
        return 0;
    }
    let Some(row) = OBJECT_DESCRIPTORS.get(descriptor) else {
        return 0;
    };
    if row.function != descriptor - 1
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return 0;
    }
    u64::from(descriptor) + 1
}

// Record the entry ABI on the subordinate row through the query row:
// return requires it unset or equal to the return layout. Out of line on
// purpose: entry has no frame to spare, and this level only queries (its
// chain costs a single rounding quantum). The caller abandons the
// invocation loudly on false.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_record_entry_abi(key: &StartKey, descriptor: u32, layout: LinuxLayout) -> bool {
    let side = unsafe { p11_object_side_get(key, descriptor, 0).as_mut() };
    match side {
        // SAFETY: a validated live map row; the layout byte is ours.
        Some(side) => unsafe {
            core::ptr::addr_of_mut!((*side).layout).write(match layout {
                LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
                LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
            });
            true
        },
        None => false,
    }
}

// H7 adapters tail: entry-fill advances ENTRY to READY after writing the
// entry verdicts; return-fill advances READY to RETURNING after the
// return-phase reads. Both are outlined like the marker/ABI helpers so the
// hot roots keep their frames. The caller abandons (entry) or drains
// (return) loudly on false.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_fill_entry(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
    null_cancel: bool,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let descriptor = side.descriptor_index;
    let Some(row) = OBJECT_DESCRIPTORS.get(descriptor) else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1)
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return false;
    }
    // KEM actions acquire through the shared KEM adapter below (FULL
    // gate, query and span guards); the generic path must not fetch
    // their arguments.
    if row.action == OBJECT_ACTION_ENCAPSULATE || row.action == OBJECT_ACTION_DECAPSULATE {
        return true;
    }
    // Entry input handles as data, applying the `capture_entry_inputs`
    // rules against the frozen map row directly. The core entry takes a
    // function ordinal through the name table (which would carry .rodata
    // string tables the BPF object forbids); the map row is already the
    // validated descriptor, so the same pure rules run without the lookup.
    // Written per input straight into the side row: holding both verdicts
    // across the argument reads costs a frame quantum the 512-byte chain
    // cannot spare.
    let import = row.action == OBJECT_ACTION_IMPORT;
    let input0 = row.input_args[0];
    let input1 = row.input_args[1];
    let mut flags = 0u32;
    let mut i = 0;
    while i < 2 {
        let arg = if i == 0 { input0 } else { input1 };
        let (status, word) = if arg == ARG_NONE {
            (handle_status::ABSENT, 0)
        } else {
            match arg_u64(ctx, arg, layout).ok() {
                None => {
                    flags |= object_flag::ARG_READ_FAILURE;
                    (handle_status::UNREADABLE, 0)
                }
                Some(0) if import => (handle_status::ABSENT, 0),
                Some(0) => (handle_status::INVALID_ZERO, 0),
                Some(word) => {
                    if layout == LinuxLayout::Ilp32 && word > u64::from(u32::MAX) {
                        (handle_status::INVALID_SPAN, 0)
                    } else {
                        (handle_status::VALUE, word)
                    }
                }
            }
        };
        // SAFETY: a validated live map row; these cells are ours.
        unsafe {
            core::ptr::addr_of_mut!((*side).inputs[i]).write(word);
            core::ptr::addr_of_mut!((*side).input_statuses[i]).write(status);
        }
        i += 1;
    }
    // Null-mechanism cancel, mirroring `apply_null_mechanism_cancel`: value
    // inputs already written above are suppressed in place.
    if null_cancel {
        let mut j = 0;
        while j < 2 {
            // SAFETY: a validated live map row; these cells are ours.
            let status = unsafe { core::ptr::addr_of!((*side).input_statuses[j]).read() };
            if status == handle_status::VALUE {
                unsafe {
                    core::ptr::addr_of_mut!((*side).input_statuses[j])
                        .write(handle_status::SUPPRESSED);
                    core::ptr::addr_of_mut!((*side).inputs[j]).write(0);
                }
            }
            j += 1;
        }
        flags |= object_flag::NULL_MECHANISM_CANCEL;
    }
    // SAFETY: a validated live map row; these fields are ours.
    unsafe {
        let old = core::ptr::addr_of!((*side).flags).read();
        core::ptr::addr_of_mut!((*side).flags).write(old | flags as u16);
        core::ptr::addr_of_mut!((*side).phase).write(2);
    }
    true
}

// H7 adapters tail: derive entry guard. Only the Derive family retains a
// result pointer here (after the single mechanism-word check); other
// families succeed trivially. Outlined separately: the inputs helper above
// already fills its 32-byte quantum. Sequencing lives in the shared
// `adapter_derive_entry`; this wrapper only binds BPF-local readers.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_entry_derive(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
) -> bool {
    // BPF-local: the descriptor lookup plus probe argument/word readers. All
    // sequencing lives in the shared adapter, executed by host tests with
    // injected readers.
    let descriptor = side.as_ref().map_or(0, |s| s.descriptor_index);
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    let mut fetch_arg = |index: u8| arg_u64(ctx, index, layout).ok();
    adapter_derive_entry(side, descriptor, row, layout, &mut fetch_arg, BpfReader)
}

// H7 adapters tail: T0 KEM entry acquisition (key input arg 2 plus
// scalar result arg 7) for exactly the two KEM actions. The generic
// input and result paths skip KEM, so this wrapper is the only KEM
// fetch site. BPF-local bindings only: probe registers/stack, the
// owned call's validated S1 output verdict, the build FULL gate. All
// sequencing lives in the shared adapter, executed by host tests
// with injected readers.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
#[cfg(bpf_target_arch = "aarch64")]
fn object_entry_kem(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
    entry_capture: u32,
    null_cancel: bool,
) -> bool {
    let descriptor = side.as_ref().map_or(0, |s| s.descriptor_index);
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    // Negative query gate from the owned call's validated S1
    // output-pointer state: only a positively non-null entry
    // ciphertext pointer authorizes the result. The bit alone is
    // never object authority.
    let output_non_null = entry_capture & capture::OUTPUT_MASK == capture::OUTPUT_NON_NULL;
    let mut fetch_arg = |index: u8| arg_u64(ctx, index, layout).ok();
    // The arg-7 source closure: constructed here, evaluated only
    // when the adapter calls it past its FULL, shape and query
    // guards. Re-gated on the descriptor so X7 is never touched
    // for another row (controller ruling 2026-12-20: no eager
    // evaluation as a helper argument).
    let mut fetch_arg7 = || {
        row.filter(|r| descriptor_takes_arg7_result(r))
            .and_then(|_| arg7_register_value(ctx))
            .map(Some)
    };
    adapter_kem_entry(
        side,
        descriptor,
        row,
        layout,
        &mut fetch_arg7,
        KEM_CAPTURE_WIRED,
        output_non_null,
        null_cancel,
        &mut fetch_arg,
    )
}

// H7 adapters tail: T0 KEM entry acquisition (key input arg 2 plus
// scalar result arg 7) for exactly the two KEM actions. The generic
// input and result paths skip KEM, so this wrapper is the only KEM
// fetch site. BPF-local bindings only: probe registers/stack, the
// owned call's validated S1 output verdict, the build FULL gate. All
// sequencing lives in the shared adapter, executed by host tests
// with injected readers.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
#[cfg(not(bpf_target_arch = "aarch64"))]
fn object_entry_kem(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
    entry_capture: u32,
    null_cancel: bool,
) -> bool {
    let descriptor = side.as_ref().map_or(0, |s| s.descriptor_index);
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    // Transient: the KEM adapter reads SP+16 through this on both
    // arches; N3b passes AArch64 a lazy X7 closure instead
    // (controller ruling 2026-12-20: no eager X7 evaluation).
    #[cfg(bpf_target_arch = "aarch64")]
    let stack_pointer = regs_stack_pointer(ctx);
    #[cfg(not(bpf_target_arch = "aarch64"))]
    let stack_pointer = unsafe { (*ctx.regs).rsp as u64 };
    // Negative query gate from the owned call's validated S1
    // output-pointer state: only a positively non-null entry
    // ciphertext pointer authorizes the result. The bit alone is
    // never object authority.
    let output_non_null = entry_capture & capture::OUTPUT_MASK == capture::OUTPUT_NON_NULL;
    let mut fetch_arg = |index: u8| arg_u64(ctx, index, layout).ok();
    adapter_kem_entry(
        side,
        descriptor,
        row,
        layout,
        stack_pointer,
        KEM_CAPTURE_WIRED,
        output_non_null,
        null_cancel,
        &mut fetch_arg,
        BpfReader,
    )
}

// H7 adapters tail: result-pointer retention for non-Derive families.
// Derive retains through its mechanism guard above and skips here, so the
// guard cannot be bypassed by a raw argument read. Arg 7 (pair second,
// unwrap) lives on the userspace stack via the frozen helper.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_entry_results(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let descriptor = side.descriptor_index;
    let Some(row) = OBJECT_DESCRIPTORS.get(descriptor) else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1)
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return false;
    }
    if row.action == OBJECT_ACTION_DERIVE {
        return true;
    }
    // KEM actions retain through the shared KEM adapter below (FULL
    // gate, query and span guards); the generic path must not fetch
    // their result pointer.
    if row.action == OBJECT_ACTION_ENCAPSULATE || row.action == OBJECT_ACTION_DECAPSULATE {
        return true;
    }
    let arg0 = row.result_args[0];
    let arg1 = row.result_args[1];
    let mut i = 0;
    while i < 2 {
        let arg = if i == 0 { arg0 } else { arg1 };
        let ptr = if arg == ARG_NONE {
            0
        } else if arg == 7 {
            // AArch64 reads X7 through the guarded accessor inside
            // this branch (controller ruling 2026-12-20); SysV keeps
            // its stack-cell read verbatim.
            #[cfg(bpf_target_arch = "aarch64")]
            {
                match result_arg7_value(ctx, row, layout) {
                    Some(value) => value,
                    None => return false,
                }
            }
            #[cfg(not(bpf_target_arch = "aarch64"))]
            {
                let rsp = unsafe { (*ctx.regs).rsp as u64 };
                match object_result_arg7_address(row, rsp, layout) {
                    Some(addr) => read_word(addr, layout).ok().unwrap_or(0),
                    None => return false,
                }
            }
        } else {
            arg_u64(ctx, arg, layout).ok().unwrap_or(0)
        };
        // SAFETY: a validated live map row; this cell is ours.
        unsafe {
            core::ptr::addr_of_mut!((*side).result_ptrs[i]).write(ptr);
        }
        i += 1;
    }
    true
}

// H7 adapters tail: Find scalar retention (capacity value plus count
// pointer). Only the Find family retains here; others succeed trivially.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_entry_find(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let descriptor = side.descriptor_index;
    let Some(row) = OBJECT_DESCRIPTORS.get(descriptor) else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1)
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return false;
    }
    if row.action != OBJECT_ACTION_FIND {
        return true;
    }
    let capacity = if row.find_capacity_arg == ARG_NONE {
        0
    } else {
        arg_u64(ctx, row.find_capacity_arg, layout)
            .ok()
            .unwrap_or(0)
    };
    let count_ptr = if row.find_count_arg == ARG_NONE {
        0
    } else {
        arg_u64(ctx, row.find_count_arg, layout).ok().unwrap_or(0)
    };
    // SAFETY: a validated live map row; these fields are ours.
    unsafe {
        core::ptr::addr_of_mut!((*side).find_capacity).write(capacity);
        core::ptr::addr_of_mut!((*side).find_count_ptr).write(count_ptr);
    }
    true
}

// H7 adapters tail: entry attribute inspection and Get header retention.
// Creation families inspect authorized template pairs into the side
// row's request lists; Get retains entry headers into the side row's Get
// fields; other families succeed trivially. Outlined after the Find
// retention: each entry adapter re-queries its side row so the helpers
// stay leaf-flat. Sequencing lives in the shared
// `adapter_attributes_entry`, executed by host tests with injected
// readers; this wrapper only binds BPF-local readers. The wired adapter
// inspects authorized pairs into the side request lists (or retains Get
// headers); refused pairs keep the honest uninspected marking.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn object_entry_attributes(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
) -> bool {
    // BPF-local: the descriptor lookup plus probe argument/word readers. All
    // sequencing lives in the shared adapter, executed by host tests with
    // injected readers.
    let descriptor = side.as_ref().map_or(0, |s| s.descriptor_index);
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    let mut fetch_arg = |index: u8| arg_u64(ctx, index, layout).ok();
    adapter_attributes_entry(
        side,
        descriptor,
        row,
        layout,
        &mut fetch_arg,
        BpfReader,
        |addr, buf| read_bytes_user(addr, buf, layout),
    )
}

// H7 adapters tail: return-fill reads both result handles at their
// retained pointers and advances READY to RETURNING. Sequencing lives in
// the shared `adapter_fill_return` (slot gates included), executed by host
// tests with injected readers; this wrapper only binds BPF-local state.
// `gate` carries layout and the explicit root continuity verdict; full-width
// RV and mechanism scalars remain separate. Five parameters fit BPF registers.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_fill_return(
    side: Option<&mut ObjectStart>,
    rv: u64,
    mech_status: u32,
    mech: u64,
    gate: u32,
) -> bool {
    let Some((layout, _)) = decode_return_gate(gate) else {
        return false;
    };
    let descriptor = side.as_ref().map_or(0, |s| s.descriptor_index);
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    adapter_fill_return_control(side, descriptor, row, rv, mech_status, mech, gate, BpfReader)
}

// Slice D emission: fill the reserved 240-byte object tail in place
// from the RETURNING side row. Outlined: the return root has no frame
// to spare, and this level costs one rounding quantum. Sequencing lives
// in the shared `adapter_tail_fill`, executed by host tests.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_tail_fill(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
) -> bool {
    // BPF-local: the descriptor lookup. All sequencing lives in the shared
    // adapter (volatile stores included), executed by host tests.
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    // SAFETY: `tail` is the exclusively owned reserved tail by contract.
    unsafe { adapter_tail_fill(tail, side, descriptor, row) }
}

// Slice D emission: stream the bounded Find protocol straight into the
// reserved tail. Outlined like the tail fill. Sequencing lives in the
// shared `adapter_emit_find`, executed by host tests with injected
// readers.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_emit_find(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    rv: u64,
    gate: u32,
) -> bool {
    let Some((layout, _)) = decode_return_gate(gate) else {
        return false;
    };
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    // SAFETY: `tail` is the exclusively owned reserved tail by contract.
    unsafe {
        adapter_emit_find_control(tail, side, descriptor, row, rv, gate, BpfReader)
    }
}

// Slice D emission: establish inspected Get results from retained entry
// state into the reserved tail's result list. Outlined like the Find
// emission: each emission level re-queries its side row so the helpers
// stay leaf-flat. Sequencing lives in the shared
// `adapter_emit_get_attributes`, executed by host tests with injected
// readers; this wrapper only binds BPF-local state. The wired adapter
// establishes retained Get results into the reserved tail's result
// list; refused returns keep the honest uninspected marking.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_emit_get_attributes(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    rv: u64,
    gate: u32,
) -> bool {
    let Some((layout, _)) = decode_return_gate(gate) else {
        return false;
    };
    let row = OBJECT_DESCRIPTORS.get(descriptor);
    // SAFETY: `tail` is the exclusively owned reserved tail by contract.
    unsafe {
        adapter_emit_get_control(
            tail,
            side,
            descriptor,
            row,
            rv,
            gate,
            BpfReader,
            |addr, buf| read_bytes_user(addr, buf, layout),
        )
    }
}

// Discard a possibly stale START row on a refusal path; a failed discard
// is capture loss and faults.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn owned_start_discard(key: &StartKey) {
    start_discard_for::<false>(key, 0);
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn start_discard_for<const JOURNAL: bool>(key: &StartKey, reason: u32) {
    if !matches!(start_remove_rc_for::<JOURNAL>(key, false, reason), 0 | -2) {
        unsafe { p11_object_fault() };
    }
}

#[inline(always)]
fn owned_discovery_get(key: &StateKey, required: bool) -> Option<&'static StartState> {
    unsafe { p11_owner_discovery_get(key, u32::from(required)).as_ref() }
}

#[inline(always)]
fn owned_discovery_insert(key: &StateKey, state: &StartState, flags: u64) -> Result<(), ()> {
    (unsafe { p11_owner_discovery_insert(key, state, flags) } == 0)
        .then_some(())
        .ok_or(())
}

#[inline(always)]
fn owned_discovery_remove(key: &StateKey, required: bool) -> Result<(), ()> {
    (unsafe { p11_owner_discovery_remove(key, u32::from(required)) } == 0)
        .then_some(())
        .ok_or(())
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn record_aggregate_start(key: &StartKey) {
    // No image mint, side row or 288-byte scratch: native construction copies
    // the verified zero prefix and writes only this original entry timestamp.
    #[cfg(feature = "counter-counts")]
    let timestamp = 0;
    #[cfg(not(feature = "counter-counts"))]
    let timestamp = unsafe { helpers::bpf_ktime_get_ns() };
    if unsafe { p11_owner_start_aggregate(key, timestamp) } != 1 {
        bump_evidence(EVIDENCE_START_INSERT_FAILURES);
    }
}

/// The probed runtime address: the uprobe `pt_regs` IP is `bp_vaddr`
/// (kernel `handle_swbp`), normalized to the target width. Private routing
/// input only (proposed allowlist-v3); never emitted to any renderer.
#[cfg(all(not(feature = "inventory-only"), bpf_target_arch = "aarch64"))]
#[inline(always)]
fn entry_ip(ctx: &ProbeContext, layout: LinuxLayout) -> u64 {
    normalize_target_word(regs_instruction_pointer(ctx), layout)
}

#[cfg(all(not(feature = "inventory-only"), not(bpf_target_arch = "aarch64")))]
#[inline(always)]
fn entry_ip(ctx: &ProbeContext, layout: LinuxLayout) -> u64 {
    normalize_target_word(unsafe { (*ctx.regs).rip as u64 }, layout)
}

/// Length relay token (see
/// `p11scope_ebpf_common::evidence_table::length_relay_kind_for_descriptor`):
/// a suppressed entry whose effective descriptor is a relay source
/// names its counted same-object outer — the key that outer's
/// length entry opened its pending evidence row under — and its own
/// descriptor, as a `completed == 2` token. The length journal root
/// fills the pending row from this inner's own V-snapshot; every
/// other root ignores the token. Nothing here counts or opens a
/// START: the suppressed call stays internal. No live outer frame
/// (a drained or unknown row) writes nothing.
#[cfg(p11scope_journal_roots)]
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn relay_token(
    completed: *mut CompletedEntry,
    pid_tgid: u64,
    object_cell: u32,
    descriptor: u32,
    layout: LinuxLayout,
) {
    let Some(row) = NEST.get_ptr(&pid_tgid) else {
        return;
    };
    // SAFETY: the live map row for this thread, read in place.
    let target = unsafe { &*row }.fold_target(object_cell);
    if target >= MAX_SLOTS {
        return;
    }
    // SAFETY: the caller's live token; field writes like the
    // completed-entry write in `p11_entry_impl`.
    unsafe {
        core::ptr::addr_of_mut!((*completed).key.pid_tgid).write(pid_tgid);
        core::ptr::addr_of_mut!((*completed).key.slot).write(target);
        core::ptr::addr_of_mut!((*completed).key._pad).write(0);
        core::ptr::addr_of_mut!((*completed).descriptor).write(descriptor);
        core::ptr::addr_of_mut!((*completed).layout).write(match layout {
            LinuxLayout::Lp64 => 1,
            LinuxLayout::Ilp32 => 2,
        });
        core::ptr::addr_of_mut!((*completed).switched).write(0);
        core::ptr::addr_of_mut!((*completed).reserved).write(0);
        core::ptr::addr_of_mut!((*completed).completed).write(2);
    }
}

#[cfg(not(feature = "inventory-only"))]
#[repr(C)]
struct CompletedEntry {
    key: StartKey,
    descriptor: u32,
    layout: u8,
    completed: u8,
    /// The slot's `SLOT_COUNT_ONLY` bit at entry (0/1). The journal
    /// root narrows only on this bit: the cookie descriptor alone
    /// cannot tell a downgraded slot from a planned descriptor 0.
    switched: u8,
    reserved: u8,
}

#[cfg(not(feature = "inventory-only"))]
impl Default for CompletedEntry {
    fn default() -> Self {
        Self {
            key: StartKey {
                pid_tgid: 0,
                slot: 0,
                _pad: 0,
            },
            descriptor: 0,
            layout: 0,
            completed: 0,
            switched: 0,
            reserved: 0,
        }
    }
}

#[cfg(not(feature = "inventory-only"))]
const _: () = assert!(core::mem::size_of::<CompletedEntry>() == 24);

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(
    ctx: ProbeContext,
    completed: *mut CompletedEntry,
) -> u32 {
    // One attach-cookie read feeds both the slot and (below) the
    // nesting length-descriptor kind; no second helper call.
    let cookie = cookie_of(&ctx);
    let slot = cookie_slot(cookie);
    if slot >= MAX_SLOTS {
        return 0;
    }
    let Some(flags) = scope_flags() else {
        // H8-D birth marker: a watched call outside the scope dirties
        // the leader row, so a later exec cannot claim an uncaptured
        // prefix as born.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        return 0;
    };
    let key = StartKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        slot,
        _pad: 0,
    };
    let Some(actual_layout) = probe_layout(&ctx) else {
        // H8-D birth marker: a refused ABI is an uncaptured call.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED);
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        return 0;
    };
    let layout = if ENTRY_ABI == ENTRY_ABI_LP64 {
        if !matches!(actual_layout, LinuxLayout::Lp64) {
            // H8-D birth marker: a refused ABI is an uncaptured call.
            #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
            #[cfg(not(feature = "counter-broad"))]
            if JOURNAL || cfg!(p11scope_birth_marker) {
                unsafe {
                    p11_instance_scope_gap();
                }
            }
            let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED);
            bump_evidence(EVIDENCE_ABI_REFUSALS);
            return 0;
        }
        LinuxLayout::Lp64
    } else if ENTRY_ABI == ENTRY_ABI_ILP32 {
        if !matches!(actual_layout, LinuxLayout::Ilp32) {
            // H8-D birth marker: a refused ABI is an uncaptured call.
            #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
            #[cfg(not(feature = "counter-broad"))]
            if JOURNAL || cfg!(p11scope_birth_marker) {
                unsafe {
                    p11_instance_scope_gap();
                }
            }
            let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED);
            bump_evidence(EVIDENCE_ABI_REFUSALS);
            return 0;
        }
        LinuxLayout::Ilp32
    } else {
        actual_layout
    };
    // In-place downgrade (A′): at most one switch read per call, and
    // only when the session armed narrowing at load. A set switch
    // narrows this call to count-only (effective descriptor 0)
    // although the link cookie still names the downgraded semantic
    // descriptor. Unarmed sessions skip the map read entirely: the
    // flags word is already in hand. Read once here, before the
    // nesting check: the stored kind must be the effective one, so
    // a switched inner contributes no kind evidence (its fold onto
    // the counted ancestor merges kind 0, a no-op). The observed bit
    // is stored in START below: the return resolves the stored
    // bit, never a re-read, so a flip between entry and return
    // cannot split the call.
    let count_only = flags & FLAG_COUNT_ONLY_ARMED != 0 && slot_count_only(slot);
    // Same-object nesting suppression (v081): a nested entry into
    // the same provider object is internal to the outer application
    // call, so it leaves before STATS/START/ring. Suppressed and
    // untracked outcomes count their own evidence cells, never
    // silently; unknown objects skip the check (exactly legacy).
    // Tail-jump wrappers (kryoptic exports) push tail-marked frames
    // whose cascade completes at the jump target's single return.
    // Switched, aggregate, and counter-flavor entries narrow to
    // descriptor 0 so the kind stored on the frame is effective.
    // Frames carry the invocation identity (the stack pointer the
    // return probe will observe), so a drained entry is consumed
    // only by its own invocation's return. An untracked tail-marked
    // entry (`TailGap`) counts but opens no START: nothing could
    // ever complete it, and an orphan START is what a later credit
    // at the same slot would consume.
    let object_cell = slot_object_cell(slot);
    let mut tail_gap = false;
    if object_cell & SLOT_OBJECT_ID_MASK != SLOT_OBJECT_UNKNOWN {
        let entry_descriptor = nesting_entry_descriptor(cookie_descriptor(cookie), count_only, flags);
        // Accounting (internal count, evidence cells) already happened
        // inside `nest_entry`; only the early returns stay here.
        match nest_entry(
            key.pid_tgid,
            slot,
            object_cell,
            entry_ret_sp(&ctx, layout),
            entry_descriptor,
        ) {
            // Length relay: a suppressed signature-length inner hands
            // its evidence to the counted outer's journal root (never
            // a count, never a START of its own).
            NestEntryAction::Suppress => {
                #[cfg(p11scope_journal_roots)]
                if JOURNAL
                    && p11scope_ebpf_common::evidence_table::length_relay_source(entry_descriptor)
                {
                    relay_token(completed, key.pid_tgid, object_cell, entry_descriptor, layout);
                }
                return 0;
            }
            NestEntryAction::TailGap => tail_gap = true,
            NestEntryAction::Count | NestEntryAction::Untracked => {}
        }
    }
    if let Some(stats) = STATS.get_ptr_mut(slot) {
        // SAFETY: a live per-CPU cell; only the field address is taken. The
        // add is atomic because a preempting program can share this CPU.
        counter_add(unsafe { core::ptr::addr_of_mut!((*stats).entered) }, 1);
    }
    if tail_gap {
        // H8-D birth marker: the call is counted but uncaptured.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        return 0;
    }
    if cfg!(feature = "counter-broad") || flags & FLAG_POLICY_AGGREGATE != 0 {
        record_aggregate_start(&key);
        return 0;
    }
    // One original entry timestamp: the native constructor binds this same
    // value to START and its side row, and S1 return duration uses it unchanged.
    let mut seed = CallStartSeed {
        ts_ns: unsafe { helpers::bpf_ktime_get_ns() },
        image: ImageIdentity::default(),
        object_required: 0,
    };
    if unsafe { p11_link_current_identity(&mut seed.image) } != 1 || seed.image.task_cookie == 0 {
        // H8-D birth marker: a call lost to identity failure is an
        // uncaptured call, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        let _ = start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_IDENTITY_REFUSED);
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        return 0;
    }
    // Task 3 Stage A: the call's private probed address and entry stamp,
    // recorded natively under its START key (its own frame: this frame does
    // not grow). A failure leaves no entry, which the return half reports as
    // an invalid, never-joining stamp. An entry orphaned by a later refusal
    // is overwritten by the key's next call or reclaimed by the LRU.
    let _ = unsafe {
        p11_instance_entry(
            &key,
            entry_ip(&ctx, layout),
            seed.image.task_cookie,
            seed.image.exec_id,
        )
    };
    // `count_only` was read once above, before the nesting check.
    if flags & FLAG_POLICY_ALLOWLISTED != 0 {
        seed.object_required = if count_only {
            0
        } else {
            object_marker_for(cookie_of(&ctx))
        };
    }
    // The final immutable seed is bound before native side allocation. No
    // pointer escapes a failed transaction; its native cleanup owns rollback.
    let start_pointer = unsafe { p11_owner_start_begin(&key, &seed) };
    if start_pointer.is_null() {
        // H8-D birth marker: a call lost to START refusal is an
        // uncaptured call, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        bump_evidence(EVIDENCE_START_INSERT_FAILURES);
        return 0;
    }
    // SAFETY: this task owns the new map row. This projection ends before
    // native custody queries/removal can read the same row through an alias.
    let start = unsafe { &mut *start_pointer };
    start.session = SESSION_NONE;
    start.mechanism = MECH_NONE;
    start.user_type = USER_TYPE_NONE;
    start.shape = shape::NONE;
    start.capture =
        capture::MECHANISM_NONE | capture::OUTPUT_NONE | capture::switched_flag(count_only);
    start.target_function = FUNCTION_NONE;

    // Materialized late on purpose: its fields stay out of entry's live set
    // across the marker call above. The descriptor table is frozen, so this
    // reads the same row it would have read earlier. A set count-only
    // switch narrows the call to COUNT_ONLY (no argument reads below).
    let semantics = if count_only {
        SlotSemantics::COUNT_ONLY
    } else {
        semantics_of(&ctx)
    };
    if let Some(value) = capture_scalar(&ctx, semantics.session_arg, layout, start) {
        start.session = value;
    }
    if let Some(value) = capture_scalar(&ctx, semantics.slot_arg, layout, start) {
        start.slot_id = value;
    }
    if let Some(value) = capture_scalar(&ctx, semantics.flags_arg, layout, start) {
        start.flags = value;
        if semantics.lifecycle == lifecycle::OPEN_SESSION && value & 0x8 != 0 {
            start.capture |= capture::ASYNC_SESSION;
        }
    }
    if let Some(value) = capture_scalar(&ctx, semantics.user_type_arg, layout, start) {
        start.user_type = finite_login_user_type(value);
    }

    if semantics.mechanism_arg != ARG_NONE {
        match capture_scalar(&ctx, semantics.mechanism_arg, layout, start) {
            None => {
                start.capture =
                    (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_UNREADABLE;
            }
            Some(0) => {
                start.capture =
                    (start.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NULL;
            }
            Some(pointer) => {
                start.mechanism_ptr = pointer;
                #[cfg(feature = "unsafe-unvalidated-metadata")]
                if flags & FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA != 0 {
                    match read_word(pointer, layout) {
                        Ok(mechanism) => {
                            start.mechanism = mechanism;
                            start.capture = (start.capture & !capture::MECHANISM_MASK)
                                | capture::MECHANISM_VALUE;
                            let parameter_shape = unsafe { MECH_SHAPE.get(&mechanism) }
                                .copied()
                                .unwrap_or(shape::NONE);
                            // Unsafe diagnostic entry publishes any
                            // readable id (the allowlisted return gate
                            // is off in this policy): flag membership
                            // misses like the return path does. A
                            // second lookup — the statement above is
                            // pinned by the decode-params source
                            // contract. Unsafe builds never carry the
                            // journal object, so no BEGIN can carry
                            // this bit.
                            if unsafe { MECH_SHAPE.get(&mechanism) }.is_none() {
                                start.capture |= capture::MECHANISM_UNREGISTERED;
                            }
                            if parameter_shape != shape::NONE {
                                // Project the narrow output from the whole
                                // CallStart pointer. No additional stack object
                                // is introduced, and the global helper's BTF
                                // contract covers only p0/p1/p2.
                                let output = unsafe {
                                    (start as *mut CallStart)
                                        .cast::<u8>()
                                        .add(core::mem::offset_of!(CallStart, p0))
                                        .cast::<ParamsOutput>()
                                };
                                let decoded_shape = unsafe {
                                    p11_decode_params(
                                        pointer,
                                        parameter_shape,
                                        layout.word_bytes() as u32,
                                        output,
                                    )
                                };
                                match decoded_shape {
                                    shape::RSA_PKCS_PSS | shape::GCM_V220 | shape::GCM_V240 => {
                                        start.shape = decoded_shape;
                                    }
                                    shape::NONE => {}
                                    _ => capture_failure(start),
                                }
                            }
                        }
                        Err(_) => {
                            start.capture = (start.capture & !capture::MECHANISM_MASK)
                                | capture::MECHANISM_UNREADABLE;
                            capture_failure(start);
                        }
                    }
                }
            }
        }
    }

    if semantics.output_arg != ARG_NONE {
        match capture_scalar(&ctx, semantics.output_arg, layout, start) {
            None => {
                start.capture =
                    (start.capture & !capture::OUTPUT_MASK) | capture::OUTPUT_UNREADABLE;
            }
            Some(pointer) => {
                start.capture = (start.capture & !capture::OUTPUT_MASK)
                    | if pointer == 0 {
                        capture::OUTPUT_NULL
                    } else {
                        capture::OUTPUT_NON_NULL
                    };
                if semantics.lifecycle == lifecycle::OPEN_SESSION {
                    start.out_ptr = pointer;
                }
            }
        }
    }

    #[cfg(feature = "unsafe-unvalidated-metadata")]
    if flags & FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA != 0 && TEMPLATE_MODE != 0 {
        if semantics.template0_arg != ARG_NONE {
            // Keep the reads nested. Holding two Option payloads across the
            // second helper call makes LLVM spill an uninitialized `None`
            // payload, which the BPF verifier rejects even though Rust would
            // test both discriminants before use.
            if let Some(template) = capture_scalar(&ctx, semantics.template0_arg, layout, start) {
                if let Some(count) =
                    capture_scalar(&ctx, semantics.template_count0_arg, layout, start)
                {
                    if TEMPLATE_MODE == 2 {
                        walk_template::<true, false>(template, count, layout, start);
                    } else {
                        walk_template::<false, false>(template, count, layout, start);
                    }
                }
            }
        }
    }
    if TEMPLATE_MODE == 0 && semantics.async_name_arg != ARG_NONE {
        if let Some(pointer) = capture_scalar(&ctx, semantics.async_name_arg, layout, start) {
            capture_async_target(pointer, start);
        }
        match semantics.lifecycle {
            lifecycle::ASYNC_JOIN => {
                if let Some(value) = capture_scalar(&ctx, semantics.async_value_arg, layout, start)
                {
                    start.async_value = value;
                } else {
                    // The id argument could not be read (capture_scalar
                    // already counted the failure): mark the value
                    // unreadable so no join runs on the default id.
                    start.capture |= capture::ASYNC_VALUE_UNREADABLE;
                }
            }
            lifecycle::ASYNC_GET_ID => {
                if let Some(pointer) =
                    capture_scalar(&ctx, semantics.async_value_arg, layout, start)
                {
                    start.out_ptr = pointer;
                }
            }
            _ => {}
        }
    }

    let object_required = start.object_required;
    let entry_capture = start.capture;
    // No mutable START projection remains live beyond this point. Native
    // queries below re-read the same immutable binding, then may remove it.
    if object_required != 0 {
        // Record the entry ABI on the subordinate row through the query
        // row: return requires it unset or equal to the return layout. The
        // marker is descriptor-plus-one by construction, so the query
        // descriptor derives from it without another cookie read. A
        // missing row here contradicts the just-committed transaction, so
        // abandon the invocation loudly instead of running half-bound.
        let recorded = object_record_entry_abi(&key, (object_required - 1) as u32, layout);
        if !recorded {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        // H7 adapters tail: entry-fill after the ABI record.
        let cancel_semantics = if count_only {
            SlotSemantics::COUNT_ONLY
        } else {
            semantics_of(&ctx)
        };
        let null_cancel = cancel_semantics.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL
            != 0
            && entry_capture & capture::MECHANISM_MASK == capture::MECHANISM_NULL;
        let fill_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_fill_entry(&ctx, fill_side, layout, null_cancel) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let derive_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_derive(&ctx, derive_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let results_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_results(&ctx, results_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let kem_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_kem(&ctx, kem_side, layout, entry_capture, null_cancel) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let find_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_find(&ctx, find_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
        let attributes_side =
            unsafe { p11_object_side_get(&key, (object_required - 1) as u32, 0).as_mut() };
        if !object_entry_attributes(&ctx, attributes_side, layout) {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_INSERT_FAILED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_START_INSERT_FAILURES);
            return 0;
        }
    }
    #[cfg(p11scope_journal_roots)]
    if JOURNAL {
        // Only the fully successful construction reaches this write. Failed
        // entry arms leave the root's initialized NONE token untouched.
        unsafe {
            // Write directly into the caller's token: an aggregate copy can
            // materialize a second token in this tightly bounded frame.
            core::ptr::addr_of_mut!((*completed).key.pid_tgid).write(key.pid_tgid);
            core::ptr::addr_of_mut!((*completed).key.slot).write(key.slot);
            core::ptr::addr_of_mut!((*completed).key._pad).write(0);
            // The token carries the cookie descriptor unchanged plus
            // the switch bit: the journal root needs the downgraded
            // cookie for its class lookup, and a narrowed 0 here
            // would be indistinguishable from a planned descriptor 0.
            core::ptr::addr_of_mut!((*completed).descriptor)
                .write(cookie_descriptor(cookie_of(&ctx)));
            core::ptr::addr_of_mut!((*completed).layout).write(match layout {
                LinuxLayout::Lp64 => 1,
                LinuxLayout::Ilp32 => 2,
            });
            // Branch-shaped, not u8::from: the descriptor-source
            // proof correlates this store through the count_only
            // branch, and a branchless select hangs its
            // flipped-polarity control.
            if count_only {
                core::ptr::addr_of_mut!((*completed).switched).write(1);
            } else {
                core::ptr::addr_of_mut!((*completed).switched).write(0);
            }
            core::ptr::addr_of_mut!((*completed).reserved).write(0);
            core::ptr::addr_of_mut!((*completed).completed).write(1);
        }
    }
    let _ = completed;
    #[cfg(feature = "unsafe-unvalidated-metadata")]
    if TEMPLATE_MODE == 3 {
        // Success never returns. Failure leaves template0 as usable partial
        // evidence and is independently disclosed below.
        unsafe { PAIR_CALLS.tail_call(&ctx, PAIR_CALLS_SECOND_SLOT) };
        bump_evidence(EVIDENCE_TEMPLATE_TAIL_FAILURES);
    }
    0
}

/// Count one completion under its CK_RV. An existing row is updated in place
/// with an atomic add; a missing row is created with BPF_NOEXIST, so a row
/// another program created meanwhile (on this CPU or another) is never
/// overwritten with a stale count, and that race falls back to the in-place
/// add. Only a full map or a failed update reports loss.
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn rv_count_add(key: &RvKey) -> bool {
    if let Some(cell) = RV_COUNTS.get_ptr_mut(key) {
        counter_add(cell, 1);
        return true;
    }
    // The initial count lives on the stack: a reference to a literal would be
    // placed in a .rodata literal pool, which loads as one more global-data map.
    let mut one = 0u64;
    // SAFETY: a plain local; the volatile store only keeps it off .rodata.
    unsafe { core::ptr::write_volatile(&mut one, 1) };
    if RV_COUNTS
        .insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)
        .is_ok()
    {
        return true;
    }
    match RV_COUNTS.get_ptr_mut(key) {
        Some(cell) => {
            counter_add(cell, 1);
            true
        }
        None => false,
    }
}

#[cfg(not(feature = "inventory-only"))]
#[cfg(not(p11scope_journal_roots))]
#[uretprobe]
pub fn p11_return(ctx: RetProbeContext) -> u32 {
    keep_endpoint_stack(&ctx);
    if !stop_gate_enter() {
        return 0;
    }
    let rc = p11_return_impl::<false, false>(ctx);
    stop_gate_leave();
    rc
}

// Length hygiene for bailed returns (v0.8.0 keymeta Task 2, spec
// section 8.2): delete the stash row so an abandoned row is never
// trusted (the next same-key entry overwrites or deletes). Builds
// without the journal stash take the empty stub.
#[cfg(p11scope_journal_roots)]
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn length_return_abandon(key: &StartKey) {
    let _ = EVIDENCE_START.remove(key);
}

#[cfg(not(p11scope_journal_roots))]
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn length_return_abandon(_key: &StartKey) {}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {
    let slot = slot_of(&ctx);
    if slot >= MAX_SLOTS {
        // No stash can exist: the entry validates the slot first, so an
        // invalid slot never retained.
        return 0;
    }
    // Same-object nesting suppression (v081): a suppressed inner's
    // return pops its frame and leaves silently (its entry already
    // counted the suppression); a tail-jump cascade completes the
    // app-called wrapper instead, crediting its slot below (the
    // wrapper's own START supplies timestamp, arguments and return
    // context; the cookie-derived descriptor stays the returning
    // link's, identical for same-name tail pairs); anything unmatched
    // runs the legacy path below exactly as before.
    let slot = match nest_return(helpers::bpf_get_current_pid_tgid(), slot, return_sp(&ctx)) {
        NestReturnAction::Silent => return 0,
        NestReturnAction::Complete(credit) => credit,
        NestReturnAction::Legacy => slot,
    };
    let Some(flags) = scope_flags() else {
        let key = StartKey {
            pid_tgid: helpers::bpf_get_current_pid_tgid(),
            slot,
            _pad: 0,
        };
        // H8-D birth marker: a return that lost its scope loses the
        // completion, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        // Entry-time scope owns this pairing record. If a task migrates out
        // of a selected cgroup mid-call, clean it up without emitting an
        // out-of-scope event and disclose the lost completion.
        match start_remove_rc_for::<JOURNAL>(&key, false, JOURNAL_REASON_SCOPE_LOST) {
            0 => bump_evidence(EVIDENCE_UNMATCHED_RETURNS),
            -2 => {}
            _ => {
                unsafe { p11_object_fault() };
                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
            }
        }
        // Length hygiene (spec section 8.2): a bailed return abandons
        // its stash row; the next same-key entry overwrites or deletes,
        // so an abandoned row is never trusted.
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    };
    let key = StartKey {
        pid_tgid: helpers::bpf_get_current_pid_tgid(),
        slot,
        _pad: 0,
    };
    let Some(layout) = ret_probe_layout(&ctx) else {
        // H8-D birth marker: a return with a refused ABI loses the
        // completion, so it dirties the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        start_discard_for::<JOURNAL>(&key, JOURNAL_REASON_ABI_REFUSED);
        bump_evidence(EVIDENCE_ABI_REFUSALS);
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    };
    // Dispatch under the same physical owner. No START reference crosses
    // an outlined call: the object branch receives only a raw live pointer.
    let start = unsafe { p11_owner_start_get(&key, 0) };
    if start.is_null() {
        // H8-D birth marker: a return without START loses the
        // completion. Absence and owner-custody refusal share this NULL,
        // so both dirty the leader row.
        #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
        #[cfg(not(feature = "counter-broad"))]
        if JOURNAL || cfg!(p11scope_birth_marker) {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    if cfg!(feature = "counter-broad") && unsafe { (*start).object_required } != 0 {
        start_discard_for::<JOURNAL>(&key, JOURNAL_REASON_ABI_REFUSED);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        if LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    // H8-D birth marker: the outlined return halves gap the leader row
    // in place at their own lost-call arms (a 12-byte global frame at
    // depth 3, inside the 512-byte chain). No lost code crosses to the
    // root: the 6.1/5.15 verifiers explore the pre-marker tail shape.
    #[cfg(p11scope_journal_roots)]
    if JOURNAL {
        return if unsafe { (*start).object_required } == 0 {
            if LENGTH {
                journal_roots::program::ordinary_return::<JournalEndLength>(
                    ctx, &key, start, flags, layout,
                )
            } else {
                journal_roots::program::ordinary_return::<JournalEndFull>(
                    ctx, &key, start, flags, layout,
                )
            }
        } else if LENGTH {
            object_return::<true, JournalEndLength>(ctx, &key, start, flags, layout)
        } else {
            object_return::<true, p11scope_ebpf_common::object_journal::JournalEndFull>(
                ctx, &key, start, flags, layout,
            )
        };
    }
    if unsafe { (*start).object_required } == 0 {
        ordinary_return(ctx, &key, start, flags, layout)
    } else {
        object_return_ordinary(ctx, &key, start, flags, layout)
    }
}

#[cfg(not(feature = "inventory-only"))]
#[derive(Clone, Copy)]
struct ReturnAccounting {
    now: u64,
    delta: u64,
    rv: u64,
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn account_return(
    ctx: &RetProbeContext,
    slot: u32,
    entry_ns: u64,
    layout: LinuxLayout,
) -> ReturnAccounting {
    #[cfg(feature = "counter-counts")]
    let (now, delta) = (0, 0);
    #[cfg(feature = "counter-counts")]
    let _ = entry_ns;
    #[cfg(not(feature = "counter-counts"))]
    let now = unsafe { helpers::bpf_ktime_get_ns() };
    #[cfg(not(feature = "counter-counts"))]
    let delta = now.saturating_sub(entry_ns);
    let rv = normalize_target_word(ctx.ret(), layout);

    if let Some(stats) = STATS.get_ptr_mut(slot) {
        // SAFETY: a live per-CPU cell; only field addresses are taken. Every
        // sum is an atomic add (a preempting program can share this CPU).
        // Ordinary `max_ns` stays best-effort. Private counter timing uses
        // the shared bounded exact-maximum policy and sticky health instead.
        unsafe {
            counter_add(core::ptr::addr_of_mut!((*stats).returned), 1);
            #[cfg(not(feature = "counter-counts"))]
            {
                counter_add(core::ptr::addr_of_mut!((*stats).total_ns), delta);
                #[cfg(feature = "counter-broad")]
                counter_max(core::ptr::addr_of_mut!((*stats).max_ns), delta);
                #[cfg(not(feature = "counter-broad"))]
                if delta > (*stats).max_ns {
                    (*stats).max_ns = delta;
                }
                #[cfg(not(feature = "counter-timestamps"))]
                {
                    let b = bucket_of(delta) as usize;
                    if b < (*stats).buckets.len() {
                        counter_add(core::ptr::addr_of_mut!((*stats).buckets[b]), 1);
                    }
                }
            }
            if rv != 0 && rv != 0x204 {
                counter_add(core::ptr::addr_of_mut!((*stats).errors), 1);
            }
        }
    }

    let rk = RvKey { slot, _pad: 0, rv };
    if !rv_count_add(&rk) {
        bump_evidence(EVIDENCE_RV_UPDATE_FAILURES);
    }

    ReturnAccounting { now, delta, rv }
}

// C_AsyncGetID return facts. Only an OK GetID is examined: a null
// output pointer produced no id, and an unreadable one leaves no trusted
// id; both mark the value unreadable with exactly one evidence bump
// (a failed entry arg read also leaves out_ptr zeroed, so that
// unreachable corner double-counts). A readable id is written through
// `out`; the caller's default stays otherwise. Outlined so the verifier
// explores this branch tree once instead of at every inlined return
// site; the scalar u32 return keeps the BTF prototype register-sized.
#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn async_get_id_fact(
    out_ptr: u64,
    rv: u64,
    lifecycle: u8,
    layout: LinuxLayout,
    out: &mut u64,
) -> u32 {
    if rv != 0 || lifecycle != lifecycle::ASYNC_GET_ID {
        return 0;
    }
    if out_ptr == 0 {
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        return capture::ASYNC_VALUE_UNREADABLE;
    }
    match read_word(out_ptr, layout) {
        Ok(value) => {
            *out = value;
            0
        }
        Err(_) => {
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            capture::ASYNC_VALUE_UNREADABLE
        }
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn capture_return_facts<const DEFER_ROUTING: bool>(
    ctx: &RetProbeContext,
    start: &CallStart,
    flags: u64,
    layout: LinuxLayout,
    accounting: ReturnAccounting,
) -> ReturnEventFacts {
    // In-place downgrade (A′): the return facts narrow exactly
    // when the entry saw the switch set. The bit comes from START,
    // never a live re-read, so a flip between entry and return
    // cannot split the call; the transport bit is masked from the
    // emitted capture word. The object side-row descriptor below
    // still comes from the link cookie: one link, so the cookie
    // descriptor is the bound descriptor (object_required - 1), and
    // a mismatch refuses on the existing fault arm.
    let semantics = if capture::switched_at_entry(start.capture) {
        SlotSemantics::COUNT_ONLY
    } else {
        semantics_of(ctx)
    };
    let mut mechanism = start.mechanism;
    let mut capture_flags = capture::without_switch_bit(start.capture);
    if flags & FLAG_POLICY_ALLOWLISTED != 0
        && return_allows_mechanism(accounting.rv)
        && start.mechanism_ptr != 0
    {
        match read_word(start.mechanism_ptr, layout) {
            Ok(value) => {
                // Mechanism ids are public constants: outside the
                // journal lane, publish the id with its call/error
                // counts even without registry membership, flagged
                // unregistered — but only when the value fits the
                // portable 32-bit mechanism space. A wider word is
                // not a public constant (a truncating provider could
                // pass through uninitialized upper bytes); it stays
                // unpublished. The journal lane keeps withholding
                // (its validator pins the capture transition set).
                // Parameters stay undecoded in both; the evidence
                // total counts every occurrence in both, including
                // wider-than-32-bit values.
                let member = unsafe { MECH_SHAPE.get(&value) }.is_some();
                if member || (!DEFER_ROUTING && value <= 0xFFFF_FFFF) {
                    mechanism = value;
                    capture_flags = (capture_flags & !capture::MECHANISM_MASK)
                        | capture::MECHANISM_VALUE;
                    if !member {
                        capture_flags |= capture::MECHANISM_UNREGISTERED;
                    }
                }
                if !member {
                    bump_evidence(EVIDENCE_UNREGISTERED_MECHANISMS);
                }
            }
            Err(_) => {
                capture_flags = (capture_flags & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
                bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            }
        }
    }
    let mut session = start.session;
    if semantics.lifecycle == lifecycle::OPEN_SESSION
        && start.out_ptr != 0
        && (accounting.rv == 0 || accounting.rv == 0x204)
    {
        // C_OpenSession wrote the handle by now. Only trust it on success.
        match read_word(start.out_ptr, layout) {
            Ok(value) => session = value,
            Err(_) => bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES),
        }
    }
    let mut async_value = start.async_value;
    // The GetID return facts run in one outlined helper (verified once,
    // not at every inlined return site); the entry default stays unless
    // a successful read overwrites it.
    capture_flags |= async_get_id_fact(
        start.out_ptr,
        accounting.rv,
        semantics.lifecycle,
        layout,
        &mut async_value,
    );

    ReturnEventFacts {
        ts_ns: accounting.now,
        duration_ns: accounting.delta,
        rv: accounting.rv,
        mechanism,
        session,
        async_value,
        capture_flags,
        pid_tgid: if DEFER_ROUTING {
            0
        } else {
            helpers::bpf_get_current_pid_tgid()
        },
        cgroup_id: if DEFER_ROUTING {
            0
        } else {
            unsafe { helpers::bpf_get_current_cgroup_id() }
        },
        root_affiliation: if DEFER_ROUTING {
            0
        } else {
            unsafe { p11_root_current_tag() }
        },
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn ordinary_return(
    ctx: RetProbeContext,
    key: &StartKey,
    start: *const CallStart,
    flags: u64,
    layout: LinuxLayout,
) -> u32 {
    let ctx = &ctx;
    let key = *key;
    // Preserve the ordinary snapshot and checked early retirement. The copy
    // is the only START data used after removal; no map reference survives.
    let start = unsafe { *start };
    if owned_start_remove(&key, true).is_err() {
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    let accounting = account_return(ctx, key.slot, start.ts_ns, layout);
    if cfg!(feature = "counter-broad") || flags & FLAG_POLICY_AGGREGATE != 0 {
        return 0;
    }
    let mut image = ImageIdentity::default();
    if unsafe { p11_link_current_identity(&mut image) } != 1
        || !image_pair_matches(start.image, image)
    {
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        // H8-D birth marker: an identity-mismatched return loses the
        // completion, so it gaps here in place at depth 3.
        #[cfg(p11scope_birth_marker)]
        #[cfg(not(feature = "counter-broad"))]
        unsafe {
            p11_instance_scope_gap();
        }
        return 0;
    }
    let facts = capture_return_facts::<false>(ctx, &start, flags, layout, accounting);
    match EVENTS.reserve::<EventRecord>(0) {
        Some(mut e) => {
            let raw = e.as_mut_ptr();
            unsafe {
                fill_call_event(
                    core::ptr::addr_of_mut!((*raw).event),
                    &start,
                    key.slot,
                    &facts,
                );
                let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).continuity));
            }
            e.submit(0);
            bump_produced(PRODUCED_EVENTS);
            0
        }
        None => {
            bump_evidence(EVIDENCE_RING_LOSS);
            // H8-D birth marker: a ring-loss return loses the
            // completion. The gap runs here in place.
            #[cfg(p11scope_birth_marker)]
            #[cfg(not(feature = "counter-broad"))]
            unsafe {
                p11_instance_scope_gap();
            }
            0
        }
    }
}

#[cfg(not(feature = "inventory-only"))]
trait ReturnPayload: Sized + 'static {
    /// Whether this record carries the 16-byte length trailer past
    /// the 608-byte payload (the 648 END+length form, spec §8.3).
    const LENGTH: bool;
    unsafe fn payload(record: *mut Self) -> *mut ObjectEventRecord;
}

#[cfg(not(feature = "inventory-only"))]
impl ReturnPayload for ObjectEventRecord {
    const LENGTH: bool = false;
    #[inline(always)]
    unsafe fn payload(record: *mut Self) -> *mut ObjectEventRecord {
        record
    }
}

#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_return_ordinary(
    ctx: RetProbeContext,
    key: &StartKey,
    start: *const CallStart,
    flags: u64,
    layout: LinuxLayout,
) -> u32 {
    let ctx = &ctx;
    let key = *key;
    // Slice D activation: query the validated side row and require
    // ready phase, attached-descriptor and retained-ABI agreement.
    // The drain retire moves after emission below: the side row must
    // stay alive while the 608-byte record is reserved and filled.
    // Query plus retire stays the drain (a monolithic native drain
    // nests too deep for return's 512-byte call-chain budget; see
    // object_producer_compiled_frames_are_bounded). Any failure
    // discards the record: no ring reservation, no facts.
    let layout_code = match layout {
        LinuxLayout::Lp64 => u32::from(OBJECT_LAYOUT_LP64),
        LinuxLayout::Ilp32 => u32::from(OBJECT_LAYOUT_ILP32),
    };
    let descriptor = cookie_descriptor(cookie_of(ctx));
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_ref() };
    if ready.is_none() {
        // H7-E2: every refusal retires identifiable owned state
        // through the checked removal before returning; the fault
        // below fires whether or not the retire settles.
        let _ = owned_start_remove(&key, true);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    let side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let agreed = side.is_some_and(|row| {
        row.descriptor_index == descriptor
            && (row.layout == 0 || u32::from(row.layout) == layout_code)
    });
    if !agreed {
        // H7-E2: retire before returning, as on every refusal arm.
        let _ = owned_start_remove(&key, true);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    let accounting = account_return(ctx, key.slot, unsafe { (*start).ts_ns }, layout);
    if flags & FLAG_POLICY_AGGREGATE != 0 {
        if owned_start_remove(&key, true).is_err() {
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        }
        return 0;
    }
    let mut image = ImageIdentity::default();
    if unsafe { p11_link_current_identity(&mut image) } != 1
        || !image_pair_matches(unsafe { (*start).image }, image)
    {
        let _ = owned_start_remove(&key, true);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        return 0;
    }
    // This short immutable borrow ends before reservation/native continuity
    // or side-row helpers. All retained START reads finish before removal.
    let facts = unsafe { capture_return_facts::<false>(ctx, &*start, flags, layout, accounting) };
    // Slice D emission: reserve the complete 608-byte record BEFORE
    // any result/attribute read. Reservation failure performs no new
    // reads: disclose loss, clean ownership, keep the aggregate
    // return/RV accounting recorded above, and return.
    let descriptor = cookie_descriptor(cookie_of(ctx));
    let rv = accounting.rv;
    let Some(mut entry) = EVENTS.reserve::<ObjectEventRecord>(0) else {
        // The fault below already refuses births; gap only when the
        // START removal settles. The gap runs here in place; the root
        // stays a plain tail dispatch for the 6.1/5.15 verifiers.
        let failed = owned_start_remove(&key, true).is_err();
        if failed {
            unsafe { p11_object_fault() };
        }
        bump_evidence(EVIDENCE_RING_LOSS);
        // H8-D birth marker: a ring-loss return whose START removal
        // settled loses the completion, so it gaps here in place.
        #[cfg(p11scope_birth_marker)]
        #[cfg(not(feature = "counter-broad"))]
        if !failed {
            unsafe {
                p11_instance_scope_gap();
            }
        }
        return 0;
    };
    // H7-E1: populate in place under ownership with the base event
    // and its continuity landing in the reserved record FIRST, then
    // the join gate before any object result read, then (with the S1
    // return-time mechanism evidence the return body just captured)
    // the result fills and tail sections. A refused join preserves only
    // the ordinary base. A found continuity entry is not a join: only the full
    // stamp predicate authorizes result/Find/attribute reads.
    let raw = entry.as_mut_ptr();
    unsafe {
        fill_call_event(
            core::ptr::addr_of_mut!((*raw).base.event),
            &*start,
            key.slot,
            &facts,
        );
        let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).base.continuity));
    }
    let joined = unsafe { continuity_joins(&(*raw).base.continuity) };
    if !joined {
        // Decide accounting before the discard below invalidates `raw`:
        // both reads are pure (reservation bytes, coverage cell).
        let bump = join_refusal_bump(
            unsafe { &(*raw).base.continuity },
            unsafe { p11_instance_coverage_cell() },
        );
        let outcome = preserve_refused_base(
            || owned_start_remove(&key, true).is_ok(),
            || unsafe { p11_object_fault() },
            // SAFETY: fill_call_event and p11_instance_return initialized
            // every byte of this 368-byte base while the reservation was
            // owned. Copy it before discard; the unfilled object tail is
            // never read, and the original failing stamps remain unchanged.
            || {
                let ok = EVENTS.output::<EventRecord>(unsafe { &(*raw).base }, 0).is_ok();
                if ok {
                    bump_produced(PRODUCED_EVENTS);
                }
                ok
            },
        );
        entry.discard(0);
        if outcome == RefusedBaseOutcome::OutputFailed {
            bump_evidence(EVIDENCE_RING_LOSS);
        }
        // Retired starts are matched (their base was emitted above):
        // only a failed retirement is a return without a recorded
        // start. The coverage gate silences retired joins when
        // continuity was never active; a failed retirement still
        // reports unmatched on every coverage state.
        let (unmatched, semantic) = refused_join_accounting(outcome, bump);
        if unmatched {
            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        }
        if semantic {
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        }
        return 0;
    }
    let tail = unsafe { core::ptr::addr_of_mut!((*raw).object) };
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_mut() };
    let filled = object_fill_return(
        ready,
        rv,
        facts.capture_flags & capture::MECHANISM_MASK,
        facts.mechanism,
        encode_return_gate(layout, joined),
    );
    // Each emission level re-queries its side row like the entry
    // adapters: the helpers stay leaf-flat (no nested native query)
    // and their measured frames count in the complete 512-byte chain.
    let tail_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let tailed = filled && object_tail_fill(tail, tail_side, descriptor);
    let find_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let get_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let emitted = tailed
        && object_emit_find(
            tail,
            find_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        )
        && object_emit_get_attributes(
            tail,
            get_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        );
    // Submit the completed ring record only after successful
    // removal; otherwise discard it and fault. H7-E2: the shared
    // cleanup decision evaluates the retirement independently of
    // emission success, so a failed fill/emission still retires owned
    // state and no read runs after either failure.
    let outcome = emission_finalize(emitted, || owned_start_remove(&key, true).is_ok());
    if !outcome.submitted {
        unsafe { p11_object_fault() };
        entry.discard(0);
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    entry.submit(0);
    bump_produced(PRODUCED_EVENTS);
    0
}

#[cfg(not(feature = "inventory-only"))]
#[inline(never)]
fn object_return<const JOURNAL: bool, Record: ReturnPayload>(
    ctx: RetProbeContext,
    key: &StartKey,
    start: *const CallStart,
    flags: u64,
    layout: LinuxLayout,
) -> u32 {
    let ctx = &ctx;
    let key = *key;
    // Slice D activation: query the validated side row and require
    // ready phase, attached-descriptor and retained-ABI agreement.
    // The drain retire moves after emission below: the side row must
    // stay alive while the 608-byte record is reserved and filled.
    // Query plus retire stays the drain (a monolithic native drain
    // nests too deep for return's 512-byte call-chain budget; see
    // object_producer_compiled_frames_are_bounded). Any failure
    // discards the record: no ring reservation, no facts.
    let layout_code = match layout {
        LinuxLayout::Lp64 => u32::from(OBJECT_LAYOUT_LP64),
        LinuxLayout::Ilp32 => u32::from(OBJECT_LAYOUT_ILP32),
    };
    let descriptor = cookie_descriptor(cookie_of(ctx));
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_ref() };
    if ready.is_none() {
        // H7-E2: every refusal retires identifiable owned state
        // through the checked removal before returning; the fault
        // below fires whether or not the retire settles.
        let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        if Record::LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    let side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let agreed = side.is_some_and(|row| {
        row.descriptor_index == descriptor
            && (row.layout == 0 || u32::from(row.layout) == layout_code)
    });
    if !agreed {
        // H7-E2: retire before returning, as on every refusal arm.
        let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_ABI_REFUSED);
        unsafe { p11_object_fault() };
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        if Record::LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    // Finish the accounting/facts storage lifetime before deep object
    // readers. Only the owned reservation and three return scalars leave
    // this block; no duplicate aggregate survives into attribute capture.
    let (mut entry, rv, mechanism, capture_flags) = {
        let accounting = account_return(ctx, key.slot, unsafe { (*start).ts_ns }, layout);
        if flags & FLAG_POLICY_AGGREGATE != 0 {
            if start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)
                .is_err()
            {
                unsafe { p11_object_fault() };
                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
            }
            if Record::LENGTH {
                length_return_abandon(&key);
            }
            return 0;
        }
        let mut image = ImageIdentity::default();
        if unsafe { p11_link_current_identity(&mut image) } != 1
            || !image_pair_matches(unsafe { (*start).image }, image)
        {
            let _ = start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED);
            unsafe { p11_object_fault() };
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            if Record::LENGTH {
                length_return_abandon(&key);
            }
            return 0;
        }
        // This short immutable borrow ends before reservation/native continuity
        // or side-row helpers. All retained START reads finish before removal.
        let facts =
            unsafe { capture_return_facts::<JOURNAL>(ctx, &*start, flags, layout, accounting) };
        // Slice D emission: reserve the complete 608-byte record BEFORE
        // any result/attribute read. Reservation failure performs no new
        // reads: disclose loss, clean ownership, keep the aggregate
        // return/RV accounting recorded above, and return.
        let Some(mut entry) = EVENTS.reserve::<Record>(0) else {
            // The fault below already refuses births; gap only when the
            // START removal settles. The gap runs here in place; the root
            // stays a plain tail dispatch for the 6.1/5.15 verifiers.
            let failed =
                start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)
                    .is_err();
            if failed {
                unsafe { p11_object_fault() };
            }
            bump_evidence(EVIDENCE_RING_LOSS);
            // H8-D birth marker: a ring-loss return whose START removal
            // settled loses the completion, so it gaps here in place.
            #[cfg(any(p11scope_birth_marker, p11scope_journal_roots))]
            #[cfg(not(feature = "counter-broad"))]
            if !failed && (JOURNAL || cfg!(p11scope_birth_marker)) {
                unsafe {
                    p11_instance_scope_gap();
                }
            }
            if Record::LENGTH {
                length_return_abandon(&key);
            }
            return 0;
        };
        // H7-E1: populate in place under ownership with the base event
        // and its continuity landing in the reserved record FIRST, then
        // the join gate before any object result read, then (with the S1
        // return-time mechanism evidence the return body just captured)
        // the result fills and tail sections. A refused join preserves only
        // the ordinary base. A found continuity entry is not a join: only the full
        // stamp predicate authorizes result/Find/attribute reads.
        let reservation = entry.as_mut_ptr();
        let raw = unsafe { Record::payload(reservation) };
        unsafe {
            fill_call_event(
                core::ptr::addr_of_mut!((*raw).base.event),
                &*start,
                key.slot,
                &facts,
            );
            #[cfg(p11scope_journal_roots)]
            if JOURNAL {
                journal_roots::program::route(core::ptr::addr_of_mut!((*raw).base.event));
            }
            let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).base.continuity));
        }
        if Record::LENGTH {
            // Sync START rows leave target_function FUNCTION_NONE, but
            // the trailer validator matches the kind against the
            // function-addressed evidence row: stamp the
            // cookie-derived ordinal so the 648 decodes. The root's
            // length dispatch guarantees a valid length descriptor
            // (misrouted and narrowed endpoints degrade to the base
            // flow before this runs), so descriptor - 1 is in range.
            // `descriptor` is the validated cookie descriptor from the
            // side-row agreement above.
            unsafe {
                core::ptr::addr_of_mut!((*raw).base.event.target_function).write(descriptor - 1);
            }
        }
        (entry, accounting.rv, facts.mechanism, facts.capture_flags)
    };
    let reservation = entry.as_mut_ptr();
    let raw = unsafe { Record::payload(reservation) };
    let joined = unsafe { continuity_joins(&(*raw).base.continuity) };
    if !joined {
        // Decide accounting before the discard below invalidates `raw`:
        // both reads are pure (reservation bytes, coverage cell).
        let bump = join_refusal_bump(
            unsafe { &(*raw).base.continuity },
            unsafe { p11_instance_coverage_cell() },
        );
        let outcome = preserve_refused_base(
            || start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_IDENTITY_REFUSED).is_ok(),
            || unsafe { p11_object_fault() },
            // SAFETY: fill_call_event and p11_instance_return initialized
            // every byte of this 368-byte base while the reservation was
            // owned. Copy it before discard; the unfilled object tail is
            // never read, and the original failing stamps remain unchanged.
            || {
                let ok = EVENTS.output::<EventRecord>(unsafe { &(*raw).base }, 0).is_ok();
                if ok {
                    bump_produced(PRODUCED_EVENTS);
                }
                ok
            },
        );
        entry.discard(0);
        if outcome == RefusedBaseOutcome::OutputFailed {
            bump_evidence(EVIDENCE_RING_LOSS);
        }
        #[cfg(p11scope_journal_roots)]
        if JOURNAL {
            journal_roots::program::gap();
        }
        // Retired starts are matched (their base was emitted above):
        // only a failed retirement is a return without a recorded
        // start. The coverage gate silences retired joins when
        // continuity was never active; a failed retirement still
        // reports unmatched on every coverage state.
        let (unmatched, semantic) = refused_join_accounting(outcome, bump);
        if unmatched {
            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        }
        if semantic {
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
        }
        if Record::LENGTH {
            length_return_abandon(&key);
        }
        return 0;
    }
    let tail = unsafe { core::ptr::addr_of_mut!((*raw).object) };
    let ready = unsafe { p11_object_side_get(&key, descriptor, 1).as_mut() };
    let filled = object_fill_return(
        ready,
        rv,
        capture_flags & capture::MECHANISM_MASK,
        mechanism,
        encode_return_gate(layout, joined),
    );
    // Each emission level re-queries its side row like the entry
    // adapters: the helpers stay leaf-flat (no nested native query)
    // and their measured frames count in the complete 512-byte chain.
    let tail_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let tailed = filled && object_tail_fill(tail, tail_side, descriptor);
    let find_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let get_side = unsafe { p11_object_side_get(&key, descriptor, 0).as_ref() };
    let emitted = tailed
        && object_emit_find(
            tail,
            find_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        )
        && object_emit_get_attributes(
            tail,
            get_side,
            descriptor,
            rv,
            encode_return_gate(layout, joined),
        );
    // Length hygiene (spec §8.2): an unemitted return never resolves
    // its trailer (which deletes), so abandon the stash row here;
    // the next same-key entry overwrites or deletes.
    if Record::LENGTH && !emitted {
        length_return_abandon(&key);
    }
    // Submit the completed ring record only after successful
    // removal; otherwise discard it and fault. H7-E2: the shared
    // cleanup decision evaluates the retirement independently of
    // emission success, so a failed fill/emission still retires owned
    // state and no read runs after either failure.
    #[cfg(p11scope_journal_roots)]
    if JOURNAL && !emitted {
        journal_roots::program::gap();
        bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
    }
    let reason = JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    #[cfg(p11scope_journal_roots)]
    let reason = if JOURNAL && emitted {
        // Length trailer (spec §8.2/§8.3): resolve the retained
        // evidence now that the join gate passed (no target read
        // before the join), and complete the matching END form. Base
        // records fold the dummy trailer away unused.
        let trailer = if Record::LENGTH {
            journal_roots::program::length_trailer_for_return(&key, ctx, rv, layout, joined)
        } else {
            LengthTrailer {
                version: 0,
                kind: 0,
                status: 0,
                reserved: [0; 4],
                value: 0,
            }
        };
        let completed = if Record::LENGTH {
            unsafe { journal_roots::program::complete_length(reservation.cast(), &key, false, &trailer) }
        } else {
            unsafe { journal_roots::program::complete(reservation.cast(), &key, false) }
        };
        let Some(reason) = completed
        else {
            // The flag conversion refused: the reservation holds no
            // header, so it can never submit. Retire the call like a
            // lost result, then gap, mirroring the reserve-failure arm.
            if start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)
                .is_err()
            {
                unsafe { p11_object_fault() };
                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
            }
            entry.discard(0);
            journal_roots::program::gap();
            bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
            return 0;
        };
        reason
    } else {
        reason
    };
    let outcome = emission_finalize(emitted, || {
        start_remove_for::<JOURNAL>(&key, true, reason).is_ok()
    });
    if !outcome.submitted {
        unsafe { p11_object_fault() };
        entry.discard(0);
        bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    entry.submit(0);
    bump_produced(PRODUCED_EVENTS);
    0
}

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
// Appended so disabled proof preparation does not move ordinary BPF lines.
#[cfg(feature = "image-bank-proof")]
mod image_bank_proof;
