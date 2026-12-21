//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Executable object-adapter sequencing: the production adapter bodies shared
//! by the BPF programs and host regression tests.
//!
//! The BPF adapters used to reimplement these protocols inline while host
//! tests executed copies, so production mutations (a neutered continuity
//! gate, an unconditional arg-5 fetch) still passed the suite. The functions
//! here ARE the adapter bodies: the BPF wrappers in `p11scope-ebpf` do only
//! BPF-local work (probe-register reads, map lookups, ring/tail pointers)
//! and call here with injected readers; host tests call the same functions
//! with instrumented readers and assert exact read sets. Every branch below
//! executes in both. All shared functions are `#[inline(always)]` so the BPF
//! call-chain frames stay identical (pinned by
//! `object_producer_compiled_frames_are_bounded`).
//!
//! Conventions (same as `object_capture`): every target-memory access goes
//! through caller-supplied `FnMut` readers; ownership/phase/continuity arrive
//! as data (`joined`, side rows, RV); span arithmetic is checked before any
//! access. `core`-only: this module compiles for BPF and host alike.

use crate::event_type;
use crate::evidence_table::{
    evidence_position, length_buffer_base, length_relay_kind_for_descriptor, LENGTH_CAPACITY_MAX,
    LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR,
};
use crate::instance;
use crate::object_capture::{
    attribute_table_span, authorize_derive_return, classify_derive_mechanism, find_flag,
    handle_status, object_flag, return_accepts_get_results, spans_overlap, validate_target_span,
    DeriveEntry, GetEntryVerdict, ReturnAuthority, CKR_BUFFER_TOO_SMALL, CKR_OK,
};
use crate::object_policy::ScalarDeriveMechanism;
use crate::object_wire::{
    ObjectAttributeListWire, ObjectCallWire, ObjectDescriptorWire, ObjectStart,
    OBJECT_ACTION_DECAPSULATE, OBJECT_ACTION_DERIVE, OBJECT_ACTION_ENCAPSULATE, OBJECT_ACTION_FIND,
    OBJECT_ACTION_GET, OBJECT_ACTION_MAX, OBJECT_ACTION_NONE, OBJECT_ATTR_LIST_UNINSPECTED,
    OBJECT_DERIVE_UNAVAILABLE, OBJECT_FLAGS_MASK, OBJECT_GUARD_NONE, OBJECT_GUARD_SCALAR_DERIVE,
    OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64,
};
// The SysV stack-cell address helper serves only the x86 KEM
// adapter arm; AArch64 resolves arg 7 from a register.
#[cfg(not(bpf_target_arch = "aarch64"))]
use crate::object_wire::object_result_arg7_address;
use crate::{
    target_word_end, CallStart, Event, ImageIdentity, InstanceContinuity, LinuxLayout, ARG_NONE,
    MAX_DESCRIPTORS,
};

/// Already captured scalar return facts for the in-place Event writer.
/// This pure constructor grants no read or semantic authority.
pub struct ReturnEventFacts {
    pub ts_ns: u64,
    pub duration_ns: u64,
    pub rv: u64,
    pub mechanism: u64,
    pub session: u64,
    pub async_value: u64,
    pub capture_flags: u32,
    pub pid_tgid: u64,
    pub cgroup_id: u64,
    pub root_affiliation: u64,
}

/// Initialize every Event byte from retained entry facts and captured scalars.
/// # Safety
/// `out` must point to an exclusively writable, aligned Event reservation;
/// it must not alias `start` or `facts`. `start` must remain valid and
/// immutable through this call: an ordinary return may use its owned snapshot
/// after retirement. For a map-backed START, the caller retains ownership
/// and ends the borrow before any helper mutates or retires that row.
#[inline(always)]
pub unsafe fn fill_call_event(
    out: *mut Event,
    start: &CallStart,
    slot: u32,
    facts: &ReturnEventFacts,
) {
    // Every Event field is initialized directly in the exclusive reservation.
    // No Event aggregate is materialized on the BPF stack.
    unsafe {
        core::ptr::write(core::ptr::addr_of_mut!((*out).ts_ns), facts.ts_ns);
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).duration_ns),
            facts.duration_ns,
        );
        core::ptr::write(core::ptr::addr_of_mut!((*out).pid_tgid), facts.pid_tgid);
        core::ptr::write(core::ptr::addr_of_mut!((*out).cgroup_id), facts.cgroup_id);
        core::ptr::write(core::ptr::addr_of_mut!((*out).session), facts.session);
        core::ptr::write(core::ptr::addr_of_mut!((*out).slot_id), start.slot_id);
        core::ptr::write(core::ptr::addr_of_mut!((*out).mechanism), facts.mechanism);
        core::ptr::write(core::ptr::addr_of_mut!((*out).flags), start.flags);
        core::ptr::write(core::ptr::addr_of_mut!((*out).rv), facts.rv);
        core::ptr::write(core::ptr::addr_of_mut!((*out).p0), start.p0);
        core::ptr::write(core::ptr::addr_of_mut!((*out).p1), start.p1);
        core::ptr::write(core::ptr::addr_of_mut!((*out).p2), start.p2);
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).async_value),
            facts.async_value,
        );
        core::ptr::write(core::ptr::addr_of_mut!((*out).slot), slot);
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).target_function),
            start.target_function,
        );
        core::ptr::write(core::ptr::addr_of_mut!((*out).user_type), start.user_type);
        core::ptr::write(core::ptr::addr_of_mut!((*out).shape), start.shape);
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!(start.attr_types),
            core::ptr::addr_of_mut!((*out).attr_types),
            1,
        );
        core::ptr::write(core::ptr::addr_of_mut!((*out).attr_count), start.attr_count);
        core::ptr::write(core::ptr::addr_of_mut!((*out).attr_total), start.attr_total);
        core::ptr::write(core::ptr::addr_of_mut!((*out).attr_bools), start.attr_bools);
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).attr_bools_seen),
            start.attr_bools_seen,
        );
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!(start.attr_types1),
            core::ptr::addr_of_mut!((*out).attr_types1),
            1,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).attr_count1),
            start.attr_count1,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).attr_total1),
            start.attr_total1,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).attr_bools1),
            start.attr_bools1,
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).attr_bools_seen1),
            start.attr_bools_seen1,
        );
        core::ptr::write(core::ptr::addr_of_mut!((*out).capture), facts.capture_flags);
        core::ptr::write(core::ptr::addr_of_mut!((*out).event_type), event_type::CALL);
        core::ptr::write(core::ptr::addr_of_mut!((*out).image), start.image);
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).child_image),
            ImageIdentity::default(),
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*out).root_affiliation),
            facts.root_affiliation,
        );
    }
}

/// Finite metadata for outlined return wrappers. The layout uses bits0–1
/// (1 LP64, 2 ia32), bit2 is the actual root continuity verdict. Full-width
/// RV, mechanism status and mechanism remain separate scalar arguments.
pub const RETURN_GATE_LAYOUT_MASK: u32 = 3;
pub const RETURN_GATE_JOINED: u32 = 4;
pub const RETURN_GATE_MASK: u32 = RETURN_GATE_LAYOUT_MASK | RETURN_GATE_JOINED;

#[inline(always)]
pub fn encode_return_gate(layout: LinuxLayout, joined: bool) -> u32 {
    let layout = match layout {
        LinuxLayout::Lp64 => 1,
        LinuxLayout::Ilp32 => 2,
    };
    layout | if joined { RETURN_GATE_JOINED } else { 0 }
}

#[inline(always)]
pub fn decode_return_gate(gate: u32) -> Option<(LinuxLayout, bool)> {
    if gate & !RETURN_GATE_MASK != 0 {
        return None;
    }
    let layout = match gate & RETURN_GATE_LAYOUT_MASK {
        1 => LinuxLayout::Lp64,
        2 => LinuxLayout::Ilp32,
        _ => return None,
    };
    Some((layout, gate & RETURN_GATE_JOINED != 0))
}

/// Actual controlled fill body, shared with host read spies. Invalid
/// metadata refuses before reaching the existing custody/continuity gates.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn adapter_fill_return_control(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    rv: u64,
    mech_status: u32,
    mech: u64,
    gate: u32,
    reader: impl crate::WordReader,
) -> bool {
    let Some((layout, joined)) = decode_return_gate(gate) else {
        return false;
    };
    adapter_fill_return(
        side,
        descriptor,
        row,
        rv,
        layout,
        mech_status,
        mech,
        joined,
        reader,
    )
}

/// Actual controlled Find body.
/// # Safety
/// `tail` must satisfy the exclusive writable tail contract of `adapter_emit_find`.
#[inline(always)]
pub unsafe fn adapter_emit_find_control(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    rv: u64,
    gate: u32,
    reader: impl crate::WordReader,
) -> bool {
    let Some((layout, joined)) = decode_return_gate(gate) else {
        return false;
    };
    unsafe { adapter_emit_find(tail, side, descriptor, row, layout, rv, joined, reader) }
}

/// Actual controlled Get body.
/// # Safety
/// `tail` must satisfy the exclusive writable tail contract of `adapter_emit_get_attributes`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub unsafe fn adapter_emit_get_control(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    rv: u64,
    gate: u32,
    reader: impl crate::WordReader,
    read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> bool {
    let Some((layout, joined)) = decode_return_gate(gate) else {
        return false;
    };
    unsafe {
        adapter_emit_get_attributes(
            tail, side, descriptor, row, layout, rv, joined, reader, read_bytes,
        )
    }
}

/// Production return-arm continuity gate: the reserved record's entry and
/// return stamps join. The BPF return root and host tests execute this same
/// field selection plus predicate; substituting one stamp for the other
/// flips the asymmetric refusal cases.
#[inline(always)]
pub fn continuity_joins(continuity: &InstanceContinuity) -> bool {
    instance::stamp_joinable(continuity.entry_stamp, continuity.return_stamp)
}

/// Join-refusal accounting shared by every gated return arm: a refused
/// join bumps `EVIDENCE_UNMATCHED_RETURNS` unless the entry stamp was
/// never recorded AND continuity was never active (`coverage` reads
/// `COVERAGE_DISABLED`: LTO-unverifiable kernels, aggregate sessions).
/// A recorded-but-mismatched entry always bumps (genuine straddle), as
/// does an unrecorded entry on an active or failed system (genuine
/// per-call failure or mid-run failure) or an unreadable cell.
#[inline(always)]
pub fn join_refusal_bump(continuity: &InstanceContinuity, coverage: u64) -> bool {
    if continuity_joins(continuity) {
        return false;
    }
    instance::entry_recorded(continuity.entry_stamp) || coverage != instance::COVERAGE_DISABLED
}

/// Production Derive entry adapter body (H7-E3): fetch the arg-1 mechanism
/// pointer, classify through the shared guard, then acquire arg 5 ONLY on
/// membership. Refused mechanisms never fetch arg 5. `fetch_arg` supplies
/// entry arguments (probe registers/stack on BPF, a spy on host);
/// `reader` reads one target word. Returns false only on custody/row
/// failure, never on a refused mechanism.
#[inline(always)]
pub fn adapter_derive_entry(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    reader: impl crate::WordReader,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let Some(row) = row else {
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
    if row.action != OBJECT_ACTION_DERIVE {
        return true;
    }
    // C_DeriveKey(hSession, pMechanism, hBaseKey, pTemplate, ulCount, phKey):
    // mechanism at arg 1, result pointer at arg 5. The ordinals below
    // duplicate the Derive row; refuse loudly if the frozen row disagrees
    // rather than reading the wrong arguments. Unreadable arguments retain
    // zero, which the return core maps to unreadable.
    if row.result_args != [5, ARG_NONE] {
        return false;
    }
    // H7-E3: membership before acquisition. The mechanism word is read
    // and classified first; the arg-5 result pointer is acquired only for
    // the accepted mechanisms, so refused calls never read arg 5 (on
    // ia32, never read its stack word).
    let mechanism_ptr = fetch_arg(1).unwrap_or(0);
    let derive = classify_derive_mechanism(mechanism_ptr, layout, reader);
    let retained = match derive {
        DeriveEntry::Accepted(_) => fetch_arg(5),
        DeriveEntry::Unavailable => None,
    };
    // SAFETY: a validated live map row on BPF (a caller-owned row on host);
    // these fields are ours.
    unsafe {
        core::ptr::addr_of_mut!(side.derive).write(derive.code());
        core::ptr::addr_of_mut!(side.result_ptrs[0]).write(retained.unwrap_or(0));
        core::ptr::addr_of_mut!(side.result_ptrs[1]).write(0);
    }
    true
}

/// H7-E4 shipping gate, now build-selected: the default build wires
/// FULL attribute capture; only the `stub-object-attributes` BPF build
/// (the v0.4.0 P0-only object) shuts it. While false, entry acquires
/// no template arguments and Get emission reads nothing.
pub const ATTRIBUTE_CAPTURE_WIRED: bool = !cfg!(feature = "stub-object-attributes");

/// Production entry attribute adapter body (H7-E4): inspect authorized
/// creation-template pairs into the side row's request lists, or retain
/// Get entry headers into the side row's Get fields. Returns false only
/// on custody/row failure; refused or unsupported templates are silent
/// outcomes, never failures. `fetch_arg` supplies entry arguments (probe
/// registers/stack on BPF, a spy on host).
///
/// Dispatch mirrors `authorize_entry_templates`: the Get family retains
/// pair zero through the Get entry seam (never request-inspected);
/// other families inspect each present pair through the request seam,
/// with the pair-zero scalars as pair one's alias peer; Derive
/// additionally requires accepted entry evidence (`side.derive`, set by
/// the Derive adapter earlier in the entry chain), and refused Derive
/// marks its present pairs uninspected without fetching or reading.
/// Absent pairs stay untouched. Inspection flag contributions merge
/// into the side flags.
///
/// The entry store lives HERE: the seams populate production side state
/// directly, so host tests observe wiring through this function — no
/// caller hand-writes the inspected outcomes. Acquisition is exact:
/// every `fetch_arg` call below is a probe register/stack read on BPF,
/// pinned by the drivers' fetch counts. Under the `stub-object-attributes`
/// build the gate below returns first and every fetch evaporates.
#[inline(always)]
// Closure plus scalar parameters map to the BPF wrapper's register-passed
// arguments; bundling them into a struct would risk wrapper stack the
// 512-byte entry chain does not have.
#[allow(clippy::too_many_arguments)]
pub fn adapter_attributes_entry(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let Some(row) = row else {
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
    // Closed shipping gate: acquire nothing. Every `fetch_arg` below
    // this line evaporates while the switch is false (the BPF wrapper
    // keeps only its descriptor lookup); the side keeps its
    // allocated-zero attribute state.
    if !ATTRIBUTE_CAPTURE_WIRED {
        return true;
    }
    if row.action == OBJECT_ACTION_GET {
        capture_get_template(side, row, layout, fetch_arg, &mut reader);
        return true;
    }
    capture_request_pairs(side, row, layout, fetch_arg, &mut reader, &mut read_bytes);
    true
}

#[inline(always)]
pub(crate) fn capture_get_template(
    side: &mut ObjectStart,
    row: &ObjectDescriptorWire,
    layout: LinuxLayout,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    mut reader: impl crate::WordReader,
) {
    let (ptr_arg, count_arg) = (row.template_args[0], row.template_args[1]);
    if ptr_arg == ARG_NONE || count_arg == ARG_NONE {
        return;
    }
    let ptr = fetch_arg(ptr_arg);
    let count = fetch_arg(count_arg);
    match (ptr, count) {
        (Some(ptr), Some(count)) => {
            let _ = production_capture_get_entry(ptr, count, layout, side, &mut reader);
        }
        _ => {
            // Clear every retained field/slot before marking acquisition
            // unavailable, including host reuse or a future retry path.
            let _ = production_capture_get_entry(0, 0, layout, side, &mut reader);
            side.flags |=
                object_flag::ARG_READ_FAILURE as u16 | crate::object_wire::GET_ENTRY_UNINSPECTED;
        }
    }
}

// The actual scalar request-pair body, separate so host spies exercise its
// acquisition and alias sequencing directly. It is called only after
// descriptor/custody validation.
#[inline(always)]
pub(crate) fn capture_request_pairs(
    side: &mut ObjectStart,
    row: &ObjectDescriptorWire,
    layout: LinuxLayout,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) {
    let present0 = row.template_args[0] != ARG_NONE && row.template_args[1] != ARG_NONE;
    let present1 = row.template_args[2] != ARG_NONE && row.template_args[3] != ARG_NONE;
    // Derive requires accepted entry evidence before any template access
    // (the same finite guard as result-pointer retention). A refused
    // Derive authorizes no template access at all, so its present pairs
    // keep the honest never-inspected marking instead of a fake
    // inspected-empty list the row presence would contradict. No fetch,
    // no read and no flag: the marking plus the unavailable derive code
    // already tell the refusal story.
    if row.action == OBJECT_ACTION_DERIVE && side.derive == OBJECT_DERIVE_UNAVAILABLE {
        if present0 {
            side.requested[0].flags = OBJECT_ATTR_LIST_UNINSPECTED;
        }
        if present1 {
            side.requested[1].flags = OBJECT_ATTR_LIST_UNINSPECTED;
        }
        return;
    }
    // Both actual pairs precede either inspection. Keep failed acquisition
    // distinct from an absent pair and from a successfully acquired count0.
    let pair0 = if present0 {
        let ptr = fetch_arg(row.template_args[0]);
        let count = fetch_arg(row.template_args[1]);
        ptr.zip(count)
    } else {
        None
    };
    let pair1 = if present1 {
        let ptr = fetch_arg(row.template_args[2]);
        let count = fetch_arg(row.template_args[3]);
        ptr.zip(count)
    } else {
        None
    };
    if (present0 && pair0.is_none()) || (present1 && pair1.is_none()) {
        // An unavailable peer has no proven span. Refuse all present lists
        // before any target read instead of silently granting the other pair.
        if present0 {
            side.requested[0].flags = OBJECT_ATTR_LIST_UNINSPECTED;
        }
        if present1 {
            side.requested[1].flags = OBJECT_ATTR_LIST_UNINSPECTED;
        }
        side.flags |= object_flag::ARG_READ_FAILURE as u16;
        return;
    }
    let mut accumulated = 0;
    if let Some((ptr, count)) = pair0 {
        accumulated |= production_inspect_request_template(
            ptr,
            count,
            pair1,
            layout,
            &mut side.requested[0],
            &mut reader,
            &mut read_bytes,
        );
    }
    if let Some((ptr, count)) = pair1 {
        accumulated |= production_inspect_request_template(
            ptr,
            count,
            pair0,
            layout,
            &mut side.requested[1],
            &mut reader,
            &mut read_bytes,
        );
    }
    side.flags |= accumulated as u16;
}

// Per-slot return gates for the unrolled fill below. Always inlined
// with value semantics: taking `&mut` of the slot scalars would pin
// them to stack addresses and spill past the 64-byte helper frame.
#[inline(always)]
fn slot_gate(arg: u8, action: u8, derive_ok: bool) -> (bool, u8) {
    if arg == ARG_NONE {
        (false, handle_status::ABSENT)
    } else if action == OBJECT_ACTION_DERIVE && !derive_ok {
        (false, handle_status::PROTOCOL_UNAVAILABLE)
    } else {
        (true, handle_status::ABSENT)
    }
}

/// Build flavor for T0 KEM capture: false only in the
/// `stub-object-attributes` (P0) BPF build. The KEM entry wrapper
/// passes this constant; the shared adapter takes it as a runtime
/// parameter so both branches run in the host suite.
pub const KEM_CAPTURE_WIRED: bool = !cfg!(feature = "stub-object-attributes");

/// Production KEM entry adapter body (T0): acquire the key input
/// (arg 2) and retain the scalar result pointer (arg 7) for exactly
/// the two KEM actions. Any other action returns true untouched.
/// False only on custody/row failure or a wrapping arg-7 stack
/// address (loud abandon, mirroring pair/unwrap); every other
/// refusal retains zero, which the return core maps to unreadable
/// with zero reads. Every KEM true return stores READY (phase 2):
/// the generic fill skips KEM, so this adapter advances the native
/// ENTRY binding itself; loud false returns keep ENTRY for cleanup.
///
/// `kem_wired` is the build FULL gate (P0 refuses before any
/// fetch); `output_non_null` is the owned call's validated S1
/// entry output-pointer verdict (encapsulation query shapes retain
/// no result); `null_cancel` mirrors the entry core's suppression.
/// `fetch_arg` supplies entry argument scalars (registers/stack);
/// `fetch_arg7` resolves the arg-7 source lazily inside the final
/// allowed branch (AAPCS64 X7 register value), never eagerly read.
/// Template headers/values, ciphertext and length values are never
/// read; args 3/4/5/6 scalars only bound span guards. Performs no
/// read for slot 1 (always absent).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
#[cfg(bpf_target_arch = "aarch64")]
pub fn adapter_kem_entry(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    fetch_arg7: &mut impl FnMut() -> Option<Option<u64>>,
    kem_wired: bool,
    output_non_null: bool,
    null_cancel: bool,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let Some(row) = row else {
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
    let encapsulate = row.action == OBJECT_ACTION_ENCAPSULATE;
    if !encapsulate && row.action != OBJECT_ACTION_DECAPSULATE {
        return true;
    }
    // The ordinals below duplicate the KEM rows; refuse loudly if
    // the frozen row disagrees rather than reading the wrong args.
    if row.input_args != [2, ARG_NONE]
        || row.result_args != [7, ARG_NONE]
        || row.template_args != [ARG_NONE, ARG_NONE, ARG_NONE, ARG_NONE]
        || row.find_capacity_arg != ARG_NONE
        || row.find_count_arg != ARG_NONE
    {
        return false;
    }
    // FULL-only reads: P0 refuses before either the input or the
    // result-pointer acquisition, fetching nothing.
    if !kem_wired {
        side.inputs = [0, 0];
        side.input_statuses = [handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT];
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    }
    // Slot-0 input rules mirror the entry core exactly.
    let mut flags = 0u32;
    let (status, word) = match fetch_arg(2) {
        None => {
            flags |= object_flag::ARG_READ_FAILURE;
            (handle_status::UNREADABLE, 0)
        }
        Some(0) => (handle_status::INVALID_ZERO, 0),
        Some(candidate) => {
            if layout == LinuxLayout::Ilp32 && candidate > u64::from(u32::MAX) {
                (handle_status::INVALID_SPAN, 0)
            } else {
                (handle_status::VALUE, candidate)
            }
        }
    };
    let (status, word) = if null_cancel && status == handle_status::VALUE {
        flags |= object_flag::NULL_MECHANISM_CANCEL;
        (handle_status::SUPPRESSED, 0)
    } else {
        (status, word)
    };
    side.inputs = [word, 0];
    side.input_statuses = [status, handle_status::ABSENT];
    side.flags = flags as u16;
    // Encapsulation query shapes retain no result pointer: only a
    // positively non-null entry ciphertext pointer authorizes the
    // output. The input scalar above stays acquired.
    if encapsulate && !output_non_null {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    }
    // The arg-7 source resolves lazily here, inside the final
    // allowed branch: callers pass a closure (SysV stack cell,
    // AAPCS64 X7 register), never an eagerly read value. A refused
    // source abandons loudly like pair/unwrap; a failed read
    // retains zeros for the return span check.
    let Some(cell) = fetch_arg7() else {
        return false;
    };
    let Some(cell) = cell else {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    };
    // An invalid result-cell span retains the pointer: return marks
    // INVALID_SPAN (never reads). Overlap guards need a valid cell.
    let word_len = layout.word_bytes() as u64;
    if target_word_end(cell, layout).is_none() {
        side.result_ptrs = [cell, 0];
        side.phase = 2;
        return true;
    }
    // Template-header guard from pointer/count scalars alone: no
    // template memory is read. Unavailable bounds withhold output.
    let (Some(template_ptr), Some(template_count)) = (fetch_arg(3), fetch_arg(4)) else {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    };
    let template_len = attribute_table_span(template_count, layout).unwrap_or(0);
    if template_count != 0 {
        if template_len == 0 || validate_target_span(template_ptr, template_len, layout).is_none() {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
        if spans_overlap(cell, word_len, template_ptr, template_len) {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
    }
    // Encapsulation length-cell guard: the arg-6 address bounds one
    // word; its value is never read. A null cell has no span.
    // Decapsulation arg 6 is a scalar length, never consulted.
    if encapsulate {
        let Some(length_cell) = fetch_arg(6) else {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        };
        if length_cell != 0
            && (target_word_end(length_cell, layout).is_none()
                || spans_overlap(cell, word_len, length_cell, word_len))
        {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
    }
    // Ciphertext guard from the arg-5 register word alone: no
    // ciphertext byte is read, and no length is consulted (D1: the
    // encapsulation length value is unreadable by policy, and the
    // decapsulation scalar length is not an authorized bound). With
    // no authorized extent, only a result cell wholly below the
    // known buffer base is provably disjoint. Unavailable bounds
    // withhold output; the qualified input above is preserved.
    let Some(ciphertext) = fetch_arg(5) else {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    };
    if ciphertext == 0 {
        if encapsulate {
            // Contradicts the non-null S1 verdict that authorized
            // this path: the required bound is unavailable.
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
    } else if cell
        .checked_add(word_len)
        .is_none_or(|end| end > ciphertext)
    {
        // Equality, interior overlap from below, at-or-above the
        // base with unknown extent, or an overflowing exclusive
        // end (saturation would hide the top-edge overlap):
        // disjointness unprovable.
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    }
    side.result_ptrs = [cell, 0];
    side.phase = 2;
    true
}

/// Production KEM entry adapter body (T0): acquire the key input
/// (arg 2) and retain the scalar result pointer (arg 7) for exactly
/// the two KEM actions. Any other action returns true untouched.
/// False only on custody/row failure or a wrapping arg-7 stack
/// address (loud abandon, mirroring pair/unwrap); every other
/// refusal retains zero, which the return core maps to unreadable
/// with zero reads. Every KEM true return stores READY (phase 2):
/// the generic fill skips KEM, so this adapter advances the native
/// ENTRY binding itself; loud false returns keep ENTRY for cleanup.
///
/// `kem_wired` is the build FULL gate (P0 refuses before any
/// fetch); `output_non_null` is the owned call's validated S1
/// entry output-pointer verdict (encapsulation query shapes retain
/// no result); `null_cancel` mirrors the entry core's suppression.
/// `fetch_arg` supplies entry argument scalars (registers/stack);
/// `reader` reads exactly one target word: the arg-7 stack slot.
/// Template headers/values, ciphertext and length values are never
/// read; args 3/4/5/6 scalars only bound span guards. Performs no
/// read for slot 1 (always absent).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
#[cfg(not(bpf_target_arch = "aarch64"))]
pub fn adapter_kem_entry(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    stack_pointer: u64,
    kem_wired: bool,
    output_non_null: bool,
    null_cancel: bool,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    mut reader: impl crate::WordReader,
) -> bool {
    let Some(side) = side else {
        return false;
    };
    let Some(row) = row else {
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
    let encapsulate = row.action == OBJECT_ACTION_ENCAPSULATE;
    if !encapsulate && row.action != OBJECT_ACTION_DECAPSULATE {
        return true;
    }
    // The ordinals below duplicate the KEM rows; refuse loudly if
    // the frozen row disagrees rather than reading the wrong args.
    if row.input_args != [2, ARG_NONE]
        || row.result_args != [7, ARG_NONE]
        || row.template_args != [ARG_NONE, ARG_NONE, ARG_NONE, ARG_NONE]
        || row.find_capacity_arg != ARG_NONE
        || row.find_count_arg != ARG_NONE
    {
        return false;
    }
    // FULL-only reads: P0 refuses before either the input or the
    // result-pointer acquisition, fetching nothing.
    if !kem_wired {
        side.inputs = [0, 0];
        side.input_statuses = [handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT];
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    }
    // Slot-0 input rules mirror the entry core exactly.
    let mut flags = 0u32;
    let (status, word) = match fetch_arg(2) {
        None => {
            flags |= object_flag::ARG_READ_FAILURE;
            (handle_status::UNREADABLE, 0)
        }
        Some(0) => (handle_status::INVALID_ZERO, 0),
        Some(candidate) => {
            if layout == LinuxLayout::Ilp32 && candidate > u64::from(u32::MAX) {
                (handle_status::INVALID_SPAN, 0)
            } else {
                (handle_status::VALUE, candidate)
            }
        }
    };
    let (status, word) = if null_cancel && status == handle_status::VALUE {
        flags |= object_flag::NULL_MECHANISM_CANCEL;
        (handle_status::SUPPRESSED, 0)
    } else {
        (status, word)
    };
    side.inputs = [word, 0];
    side.input_statuses = [status, handle_status::ABSENT];
    side.flags = flags as u16;
    // Encapsulation query shapes retain no result pointer: only a
    // positively non-null entry ciphertext pointer authorizes the
    // output. The input scalar above stays acquired.
    if encapsulate && !output_non_null {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    }
    // The arg-7 stack address must compute before any target read;
    // a wrapping address abandons loudly like pair/unwrap.
    let Some(arg7) = object_result_arg7_address(row, stack_pointer, layout) else {
        return false;
    };
    let Ok(cell) = reader.read_word(arg7, layout) else {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    };
    // An invalid result-cell span retains the pointer: return marks
    // INVALID_SPAN (never reads). Overlap guards need a valid cell.
    let word_len = layout.word_bytes() as u64;
    if target_word_end(cell, layout).is_none() {
        side.result_ptrs = [cell, 0];
        side.phase = 2;
        return true;
    }
    // Template-header guard from pointer/count scalars alone: no
    // template memory is read. Unavailable bounds withhold output.
    let (Some(template_ptr), Some(template_count)) = (fetch_arg(3), fetch_arg(4)) else {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    };
    let template_len = attribute_table_span(template_count, layout).unwrap_or(0);
    if template_count != 0 {
        if template_len == 0 || validate_target_span(template_ptr, template_len, layout).is_none() {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
        if spans_overlap(cell, word_len, template_ptr, template_len) {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
    }
    // Encapsulation length-cell guard: the arg-6 address bounds one
    // word; its value is never read. A null cell has no span.
    // Decapsulation arg 6 is a scalar length, never consulted.
    if encapsulate {
        let Some(length_cell) = fetch_arg(6) else {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        };
        if length_cell != 0
            && (target_word_end(length_cell, layout).is_none()
                || spans_overlap(cell, word_len, length_cell, word_len))
        {
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
    }
    // Ciphertext guard from the arg-5 register word alone: no
    // ciphertext byte is read, and no length is consulted (D1: the
    // encapsulation length value is unreadable by policy, and the
    // decapsulation scalar length is not an authorized bound). With
    // no authorized extent, only a result cell wholly below the
    // known buffer base is provably disjoint. Unavailable bounds
    // withhold output; the qualified input above is preserved.
    let Some(ciphertext) = fetch_arg(5) else {
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    };
    if ciphertext == 0 {
        if encapsulate {
            // Contradicts the non-null S1 verdict that authorized
            // this path: the required bound is unavailable.
            side.result_ptrs = [0, 0];
            side.phase = 2;
            return true;
        }
    } else if cell
        .checked_add(word_len)
        .is_none_or(|end| end > ciphertext)
    {
        // Equality, interior overlap from below, at-or-above the
        // base with unknown extent, or an overflowing exclusive
        // end (saturation would hide the top-edge overlap):
        // disjointness unprovable.
        side.result_ptrs = [0, 0];
        side.phase = 2;
        return true;
    }
    side.result_ptrs = [cell, 0];
    side.phase = 2;
    true
}

/// `CKR_SIGNATURE_INVALID` (192, PKCS#11 v2.40): a rejected verify
/// input length is ambiguous evidence (the provider may fail fast on
/// a length mismatch), so it is never admitted (K2).
pub const CKR_SIGNATURE_INVALID: u64 = 192;

/// The `EVIDENCE_START` stash row: one retained length cell or scalar
/// snapshot per in-flight call at a length endpoint (spec §8.2).
/// Exactly 32 bytes; the BPF map and the stop scrub share this shape.
/// Holds raw target words: deliberately no `Debug` (like the other
/// stash rows, it must never be logged verbatim).
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceStart {
    /// Retained S-cell pointer or V-scalar snapshot.
    pub ev_cell: u64,
    /// The START row's entry timestamp, snapshotted at entry: the
    /// return binding (fix9 R4 — no native accessor added).
    pub ev_ts_ns: u64,
    /// `LENGTH_KIND_SCELL` or `LENGTH_KIND_VSCALAR`.
    pub ev_kind: u8,
    /// `OBJECT_LAYOUT_LP64` or `OBJECT_LAYOUT_ILP32`.
    pub ev_layout: u8,
    /// Zero on an ordinary endpoint's row. A relay outer's row is
    /// [`EV_FLAG_RELAY_PENDING`] (opened, no kind) until a nested
    /// same-provider inner fills it, then [`EV_FLAG_RELAYED`].
    pub ev_flags: u16,
    /// Reserved, always zero.
    pub reserved: [u8; 12],
}

const _: () = assert!(core::mem::size_of::<EvidenceStart>() == 32);
const _: () = assert!(core::mem::align_of::<EvidenceStart>() == 8);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_cell) == 0);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_ts_ns) == 8);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_kind) == 16);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_layout) == 17);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_flags) == 18);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, reserved) == 20);

/// [`EvidenceStart::ev_flags`]: a relay outer's open row, kind 0 and
/// no value, waiting for the nested same-provider inner's V-scalar.
pub const EV_FLAG_RELAY_PENDING: u16 = 1;
/// [`EvidenceStart::ev_flags`]: a relay outer's row filled by the
/// first accepted nested inner fill (kind V-scalar, the inner's
/// snapshot); a refused fill leaves the row pending.
pub const EV_FLAG_RELAYED: u16 = 2;

/// Open a relay outer's pending row at its length entry (see
/// [`crate::evidence_table::length_relay_kind_for_descriptor`]): no
/// argument fetch and no read, only the START stamp and the layout
/// binding the outer's own return. Refuses (zeroed `out`) for every
/// descriptor that is not a relay outer.
#[inline(always)]
pub fn relay_pending_row(
    out: &mut EvidenceStart,
    descriptor: u32,
    layout: LinuxLayout,
    start_ts_ns: u64,
) -> bool {
    *out = EvidenceStart::default();
    if descriptor >= MAX_DESCRIPTORS || length_relay_kind_for_descriptor(descriptor).is_none() {
        return false;
    }
    out.ev_ts_ns = start_ts_ns;
    out.ev_layout = match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    };
    out.ev_flags = EV_FLAG_RELAY_PENDING;
    true
}

/// Fill a pending relay row from one suppressed nested inner's entry
/// evidence (the inner's own [`adapter_length_entry`] result, bound
/// to the outer's START stamp). Only a pending row takes a fill, so
/// the first accepted fill wins and an ordinary endpoint's row is
/// never touched; only an ordinary V-scalar with the row's layout
/// and stamp fills it. A refused fill leaves the row pending for a
/// later relay source. Returns whether the row changed.
#[inline(always)]
pub fn relay_fill(row: &mut EvidenceStart, inner: &EvidenceStart) -> bool {
    if row.ev_flags != EV_FLAG_RELAY_PENDING || row.ev_kind != 0 {
        return false;
    }
    if inner.ev_kind != LENGTH_KIND_VSCALAR
        || inner.ev_flags != 0
        || inner.ev_layout != row.ev_layout
        || inner.ev_ts_ns != row.ev_ts_ns
    {
        return false;
    }
    row.ev_cell = inner.ev_cell;
    row.ev_kind = LENGTH_KIND_VSCALAR;
    row.ev_flags = EV_FLAG_RELAYED;
    true
}

/// Whether a relay outer's return emits the END+length form: only a
/// row an inner filled. A still-pending row (no nested inner, or the
/// inner carried no evidence) completes in the base form, exactly
/// like a non-nested call at a kindless endpoint.
#[inline(always)]
pub fn relay_row_relayed(row: &EvidenceStart) -> bool {
    row.ev_flags == EV_FLAG_RELAYED && row.ev_kind == LENGTH_KIND_VSCALAR
}

/// Length-evidence return verdicts: a captured length word, an
/// unavailable shape (trailer status 0, zero value), or a stash
/// mismatch (trailer status 0 plus the mismatch count — deleted,
/// never a guessed length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthReturnVerdict {
    Value(u64),
    Unavailable,
    StashMismatch,
}

/// Production length-evidence entry adapter body (spec §5.1, §8.2):
/// retain the S-cell pointer with the entry guards, or snapshot the
/// V-scalar with no dereference. Returns true with `out` filled on
/// retention, false with `out` zeroed on every unavailable shape
/// (fail closed, never a guessed bound). The BPF wrapper inserts on
/// true (overwrite) and deletes on false (a stale row is never
/// trusted); full-map insert failures land in their own evidence
/// counter, never silent.
///
/// `descriptor` is the canonical descriptor (`function + 1`); 0,
/// out-of-range, unlisted and info descriptors retain nothing with
/// zero reads. `start_ts_ns` is the START row's entry timestamp to
/// bind. `fetch_arg` supplies entry argument scalars (probe
/// registers/stack on BPF, a spy on host); `reader` reads one target
/// word: the entry capacity, S-cells only.
///
/// Shared guarded length-argument acquisition (spec §5.1, §8.2):
/// fetch each masked word through `$fetch` into the caller's
/// `$words` slots beside its `$present` mask. The BPF stash invokes
/// this with `arg_u64`, expanding to the literal index calls the
/// verifier requires; host twins invoke it with a spy, so the exact
/// fetch sequence is asserted on the production expression itself.
/// Every index is a compile-time-constant literal under its own
/// mask bit: a dynamic index would become register-offset pt_regs
/// arithmetic (`ctx += reg`), which the verifier rejects
/// ("dereference of modified ctx ptr" on 6.6/6.12/7.0). Index 0 is
/// never an approved length position and is never fetched. A failed
/// fetch leaves its slot zero and its presence bit unset. A zero
/// mask fetches nothing. A macro, not a function: the expansion is
/// the historical inline fetch block verbatim, so the BPF bytes and
/// frames do not move.
#[macro_export]
macro_rules! acquire_length_entry_args {
    ($fetch:path, $ctx:expr, $layout:expr, $mask:expr, $words:ident, $present:ident) => {
        if $mask & 0x02 != 0 {
            if let Ok(word) = $fetch($ctx, 1, $layout) {
                $words[1] = word;
                $present |= 0x02;
            }
        }
        if $mask & 0x04 != 0 {
            if let Ok(word) = $fetch($ctx, 2, $layout) {
                $words[2] = word;
                $present |= 0x04;
            }
        }
        if $mask & 0x08 != 0 {
            if let Ok(word) = $fetch($ctx, 3, $layout) {
                $words[3] = word;
                $present |= 0x08;
            }
        }
        if $mask & 0x10 != 0 {
            if let Ok(word) = $fetch($ctx, 4, $layout) {
                $words[4] = word;
                $present |= 0x10;
            }
        }
        if $mask & 0x20 != 0 {
            if let Ok(word) = $fetch($ctx, 5, $layout) {
                $words[5] = word;
                $present |= 0x20;
            }
        }
        if $mask & 0x40 != 0 {
            if let Ok(word) = $fetch($ctx, 6, $layout) {
                $words[6] = word;
                $present |= 0x40;
            }
        }
    };
}

#[inline(always)]
pub fn adapter_length_entry(
    out: &mut EvidenceStart,
    descriptor: u32,
    layout: LinuxLayout,
    start_ts_ns: u64,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    mut reader: impl crate::WordReader,
) -> bool {
    *out = EvidenceStart::default();
    if descriptor == 0 || descriptor >= MAX_DESCRIPTORS {
        return false;
    }
    let function = descriptor - 1;
    let Some(row) = evidence_position(function) else {
        return false;
    };
    if row.info {
        return false;
    }
    let word_len = layout.word_bytes() as u64;
    let layout_code = match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    };
    if row.length_cell_arg != ARG_NONE && row.length_scalar_arg == ARG_NONE {
        // S-protocol: retain the cell with the entry guards (null →
        // no retention; entry capacity with the 1 MiB cap; full-span;
        // disjointness against the buffer base on either side, with
        // the explicit null-base rule: a NULL base skips the check
        // and the cell still reads — query shapes read).
        let Some(cell) = fetch_arg(row.length_cell_arg) else {
            return false;
        };
        if cell == 0 {
            return false;
        }
        if target_word_end(cell, layout).is_none() {
            return false;
        }
        let Ok(capacity) = reader.read_word(cell, layout) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && capacity > u64::from(u32::MAX) {
            return false;
        }
        if capacity > LENGTH_CAPACITY_MAX {
            return false;
        }
        let base_arg = length_buffer_base(function);
        if base_arg == ARG_NONE {
            // An S-row without a base is table skew: fail closed,
            // never an unguarded retention.
            return false;
        }
        let Some(base) = fetch_arg(base_arg) else {
            return false;
        };
        if base != 0 {
            if base.checked_add(capacity).is_none() {
                return false;
            }
            if spans_overlap(cell, word_len, base, capacity) {
                return false;
            }
        }
        *out = EvidenceStart {
            ev_cell: cell,
            ev_ts_ns: start_ts_ns,
            ev_kind: LENGTH_KIND_SCELL,
            ev_layout: layout_code,
            ev_flags: 0,
            reserved: [0; 12],
        };
        true
    } else if row.length_scalar_arg != ARG_NONE && row.length_cell_arg == ARG_NONE {
        // V-protocol: snapshot the register/stack word; no
        // dereference, no pointer retention, no read.
        let Some(scalar) = fetch_arg(row.length_scalar_arg) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && scalar > u64::from(u32::MAX) {
            return false;
        }
        *out = EvidenceStart {
            ev_cell: scalar,
            ev_ts_ns: start_ts_ns,
            ev_kind: LENGTH_KIND_VSCALAR,
            ev_layout: layout_code,
            ev_flags: 0,
            reserved: [0; 12],
        };
        true
    } else {
        // A corrupt row (both or neither position set) retains nothing.
        false
    }
}

/// Production length-evidence return adapter body (spec §5.1, §8.2):
/// resolve the retained evidence against the return RV and the owned
/// lifetime. `evidence` is the stash row (the caller holds a copy;
/// the BPF wrapper deletes the row on every path). `start_ts_ns` is
/// the START row's timestamp (`None` when the row is gone). Refused
/// joins, stamp/layout mismatches, failure RVs and unknown kinds
/// resolve without reading; S-cells read once on CKR_OK and
/// CKR_BUFFER_TOO_SMALL (the exact required length, kept as
/// corroboration userspace-side); V-scalars resolve the snapshot on
/// CKR_OK alone. No retry after return.
#[inline(always)]
pub fn adapter_length_return(
    evidence: &EvidenceStart,
    start_ts_ns: Option<u64>,
    rv: u64,
    layout: LinuxLayout,
    joined: bool,
    mut reader: impl crate::WordReader,
) -> LengthReturnVerdict {
    use LengthReturnVerdict::{StashMismatch, Unavailable, Value};
    if !joined {
        return Unavailable;
    }
    let layout_code = match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    };
    if evidence.ev_layout != layout_code {
        return StashMismatch;
    }
    if start_ts_ns != Some(evidence.ev_ts_ns) {
        return StashMismatch;
    }
    if evidence.ev_kind == LENGTH_KIND_SCELL {
        // PENDING never reads (a pending result is never a length);
        // failure RVs never read; no retry after return.
        if rv != CKR_OK && rv != CKR_BUFFER_TOO_SMALL {
            return Unavailable;
        }
        let Ok(value) = reader.read_word(evidence.ev_cell, layout) else {
            return Unavailable;
        };
        if layout == LinuxLayout::Ilp32 && value > u64::from(u32::MAX) {
            return Unavailable;
        }
        Value(value)
    } else if evidence.ev_kind == LENGTH_KIND_VSCALAR {
        if rv != CKR_OK {
            return Unavailable;
        }
        Value(evidence.ev_cell)
    } else {
        Unavailable
    }
}

/// The `INFO_START` stash row: one retained info pointer plus the
/// snapshotted slot/mechanism scalars per in-flight call at an info
/// endpoint (spec §17.4). Exactly 32 bytes; the BPF map and the stop
/// scrub share this shape. Holds raw target words: deliberately no
/// `Debug` (like the other stash rows, it must never be logged
/// verbatim).
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct InfoStart {
    /// Retained info-struct pointer.
    pub info_ptr: u64,
    /// Snapshotted slot id (0 for `C_GetInfo`).
    pub slot: u64,
    /// Snapshotted mechanism id (0 except `C_GetMechanismInfo`).
    pub mechanism: u64,
    /// `INFO_KIND_*`.
    pub kind: u8,
    /// `INFO_LAYOUT_*`.
    pub layout: u8,
    /// Reserved, always zero.
    pub reserved: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<InfoStart>() == 32);
const _: () = assert!(core::mem::align_of::<InfoStart>() == 8);
const _: () = assert!(core::mem::offset_of!(InfoStart, info_ptr) == 0);
const _: () = assert!(core::mem::offset_of!(InfoStart, slot) == 8);
const _: () = assert!(core::mem::offset_of!(InfoStart, mechanism) == 16);
const _: () = assert!(core::mem::offset_of!(InfoStart, kind) == 24);
const _: () = assert!(core::mem::offset_of!(InfoStart, layout) == 25);
const _: () = assert!(core::mem::offset_of!(InfoStart, reserved) == 26);

/// Maximum tracked in-flight info calls per thread (spec §17.4).
/// The p11-kit proxy nests info calls two deep (proxy into
/// provider); seven is 3.5x headroom over the observed shape, and
/// the 32-byte row keeps the stopped scrub's key/value shape. A
/// deeper nest degrades that call to usage-only with
/// `INFO_EVIDENCE_INSERT_FAILURES` (the kind-0 precedent: loud,
/// never a silent leak).
pub const INFO_LIVE_DEPTH: usize = 7;

/// The `INFO_LIVE` live-set row: the endpoint slots this thread
/// currently has stashed in `INFO_START`, in push order. Exactly
/// 32 bytes; the exit/exec drain replays these slots instead of
/// sweeping the whole endpoint capacity (a runtime-bound sweep
/// costs the verifier ~400k states; this const-bound replay costs
/// a few hundred). Push/pop mirror the stash row lifecycle: push
/// before insert (undone when the insert fails), pop exactly when
/// the return deletes a row. Holds endpoint ids only, never target
/// words, so `Debug` is safe here (unlike the stash rows).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InfoLiveSet {
    /// Live slots in `slots[..len]`; always `<= INFO_LIVE_DEPTH`.
    pub len: u32,
    /// Pushed endpoints in call order; only `..len` is live.
    pub slots: [u32; INFO_LIVE_DEPTH],
}

const _: () = assert!(core::mem::size_of::<InfoLiveSet>() == 32);
const _: () = assert!(core::mem::align_of::<InfoLiveSet>() == 4);
const _: () = assert!(core::mem::offset_of!(InfoLiveSet, len) == 0);
const _: () = assert!(core::mem::offset_of!(InfoLiveSet, slots) == 4);

impl InfoLiveSet {
    /// Record a stashed endpoint; false when the set is full (the
    /// caller must skip the stash and count the refusal).
    /// `get_mut`, never indexing: a bounds check would keep its
    /// panic path in the BPF object, which the object checker
    /// rejects.
    #[inline(always)]
    pub fn push_slot(&mut self, endpoint: u32) -> bool {
        let len = self.len as usize;
        if len >= INFO_LIVE_DEPTH {
            return false;
        }
        let Some(slot) = self.slots.get_mut(len) else {
            return false;
        };
        *slot = endpoint;
        self.len = len as u32 + 1;
        true
    }

    /// Release the innermost stashed endpoint (calls return in
    /// LIFO order, so the return's slot is always the top when its
    /// entry pushed). False — leaving the set untouched — when
    /// empty or when the top is another call's slot (an unpushed
    /// return never disturbs a live ancestor).
    #[inline(always)]
    pub fn pop_top_if(&mut self, endpoint: u32) -> bool {
        let len = self.len as usize;
        if len == 0 || len > INFO_LIVE_DEPTH {
            return false;
        }
        if self.slots.get(len - 1) != Some(&endpoint) {
            return false;
        }
        self.len = len as u32 - 1;
        true
    }

    /// True when no call is tracked (the row may be retired).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Info-evidence return verdicts: packed payload ranges with the
/// exact length, an unreadable struct (status-1 record, joins to
/// nothing), a silent non-OK return (no record), or a stash mismatch
/// (deleted and counted, never a guessed byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoReturnVerdict {
    Emit(u8),
    Unavailable,
    Silent,
    StashMismatch,
}

/// Production info-evidence entry adapter body (spec §17.1, §17.4):
/// retain the info-struct pointer with the full-span guard and
/// snapshot the per-kind slot/mechanism scalars. Returns true with
/// `out` filled on retention, false with `out` zeroed on every
/// unavailable shape (fail closed, never a guessed bound). The BPF
/// wrapper inserts on true (overwrite) and deletes on false (a stale
/// row is never trusted); full-map insert failures land in their own
/// evidence counter, never silent.
///
/// `kind` is the endpoint's `INFO_KIND` cell (0, unknown and
/// out-of-range kinds retain nothing with zero reads). The entry
/// reads nothing from the target: no dereference, only retention.
#[inline(always)]
pub fn adapter_info_entry(
    out: &mut InfoStart,
    kind: u8,
    layout: LinuxLayout,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
) -> bool {
    use crate::inventory_info::{
        info_mechanism_arg, info_pointer_arg, info_slot_arg, info_span_size, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64,
    };
    *out = InfoStart::default();
    let Some(pointer_arg) = info_pointer_arg(kind) else {
        return false;
    };
    let Some(span) = info_span_size(kind, layout) else {
        return false;
    };
    let Some(ptr) = fetch_arg(pointer_arg) else {
        return false;
    };
    if ptr == 0 {
        return false;
    }
    if validate_target_span(ptr, u64::from(span), layout).is_none() {
        return false;
    }
    let mut slot = 0u64;
    if let Some(arg) = info_slot_arg(kind) {
        let Some(value) = fetch_arg(arg) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && value > u64::from(u32::MAX) {
            return false;
        }
        slot = value;
    }
    let mut mechanism = 0u64;
    if let Some(arg) = info_mechanism_arg(kind) {
        let Some(value) = fetch_arg(arg) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && value > u64::from(u32::MAX) {
            return false;
        }
        mechanism = value;
    }
    *out = InfoStart {
        info_ptr: ptr,
        slot,
        mechanism,
        kind,
        layout: match layout {
            LinuxLayout::Lp64 => INFO_LAYOUT_LP64,
            LinuxLayout::Ilp32 => INFO_LAYOUT_ILP32,
        },
        reserved: [0; 6],
    };
    true
}

/// Production info-evidence return adapter body (spec §17.1, §17.4):
/// resolve the retained pointer against the return RV and the owned
/// layout. `stash` is the stash row (the caller holds a copy; the
/// BPF wrapper deletes the row on every path). Layout skew and
/// unknown kinds mismatch; non-OK returns (including an explicit
/// `BUFFER_TOO_SMALL`: info structs have no query shape) resolve
/// silent with zero reads; `CKR_OK` packs the §17.1 ranges in struct
/// address order into `payload` with zero slack, or resolves
/// unavailable with a zeroed payload when any range is unreadable.
/// No retry after return.
#[inline(always)]
pub fn adapter_info_return(
    stash: &InfoStart,
    rv: u64,
    layout: LinuxLayout,
    payload: &mut [u8; crate::inventory_info::INFO_PAYLOAD_MAX],
    reader: &mut impl crate::InfoByteReader,
) -> InfoReturnVerdict {
    use crate::inventory_info::{
        info_read_ranges, zero_info_payload, INFO_LAYOUT_ILP32, INFO_LAYOUT_LP64,
    };
    use InfoReturnVerdict::{Emit, Silent, StashMismatch, Unavailable};
    let layout_code = match layout {
        LinuxLayout::Lp64 => INFO_LAYOUT_LP64,
        LinuxLayout::Ilp32 => INFO_LAYOUT_ILP32,
    };
    if stash.layout != layout_code {
        return StashMismatch;
    }
    let Some(list) = info_read_ranges(stash.kind, layout) else {
        return StashMismatch;
    };
    if rv != CKR_OK {
        return Silent;
    }
    zero_info_payload(payload);
    let mut dst = 0usize;
    let mut index = 0u8;
    while index < list.count {
        // Explicit guards before every runtime index (the length
        // stash precedent): the verifier sees bounded accesses, and
        // a corrupt table fails closed instead of panicking.
        if index as usize >= list.ranges.len() {
            zero_info_payload(payload);
            return Unavailable;
        }
        let (off, len) = list.ranges[index as usize];
        let len = len as usize;
        let Some(end) = dst.checked_add(len) else {
            zero_info_payload(payload);
            return Unavailable;
        };
        if end > payload.len() {
            zero_info_payload(payload);
            return Unavailable;
        }
        let Some(addr) = stash.info_ptr.checked_add(u64::from(off)) else {
            zero_info_payload(payload);
            return Unavailable;
        };
        if reader
            .read_bytes(addr, layout, &mut payload[dst..end])
            .is_err()
        {
            zero_info_payload(payload);
            return Unavailable;
        }
        dst = end;
        index += 1;
    }
    let Ok(len) = u8::try_from(dst) else {
        zero_info_payload(payload);
        return Unavailable;
    };
    Emit(len)
}

#[inline(always)]
fn slot_span(ptr: u64, layout: LinuxLayout) -> (bool, u8) {
    if ptr == 0 {
        (false, handle_status::UNREADABLE)
    } else if target_word_end(ptr, layout).is_none() {
        (false, handle_status::INVALID_SPAN)
    } else {
        (true, handle_status::ABSENT)
    }
}

#[inline(always)]
fn slot_word(ptr: u64, layout: LinuxLayout, reader: &mut impl crate::WordReader) -> (u8, u64) {
    match reader.read_word(ptr, layout) {
        Err(()) => (handle_status::UNREADABLE, 0),
        Ok(0) => (handle_status::INVALID_ZERO, 0),
        Ok(observed) => {
            if layout == LinuxLayout::Ilp32 && observed > u64::from(u32::MAX) {
                (handle_status::INVALID_SPAN, 0)
            } else {
                (handle_status::VALUE, observed)
            }
        }
    }
}

/// Production return-fill adapter body (H7-E1): refuse before any read
/// unless continuity joined, then read both result handles at their
/// retained pointers and advance READY to RETURNING, mirroring
/// `capture_return_handles`. Find carries its facts in the Find section
/// (emission reads the retained array base, never a handle) and skips
/// here; families without results keep absent cells. `rv` is the
/// normalized return value, `mech_status`/`mech` the S1 return-time
/// mechanism evidence. Slot-0 VALUE is pre-cross-check until the pair
/// alias/duplicate/partial rules below recompute both slots from the
/// retained pointers; emission never trusts slot-0 as final.
#[inline(always)]
// This semantic body stays inlined into the checked five-register wrapper;
// no local context aggregate crosses the tightly bounded return chain.
#[allow(clippy::too_many_arguments)]
pub fn adapter_fill_return(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    rv: u64,
    layout: LinuxLayout,
    mech_status: u32,
    mech: u64,
    joined: bool,
    mut reader: impl crate::WordReader,
) -> bool {
    // H7-E1 enforcement inside the executed flow: refused continuity reads
    // nothing, however the adapter was reached.
    if !joined {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 2 {
        return false;
    }
    let Some(row) = row else {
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
        // Derive return authorization is the full S1 match: accepted
        // entry evidence, CKR_OK, and existing MECHANISM_VALUE return
        // evidence exactly equal to the entry code. Entry-nonzero alone
        // never authorizes the phKey read.
        let derive_entry = match side.derive {
            1 => DeriveEntry::Accepted(ScalarDeriveMechanism::DhPkcs),
            2 => DeriveEntry::Accepted(ScalarDeriveMechanism::Sha256),
            3 => DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1),
            4 => DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1Cofactor),
            5 => DeriveEntry::Accepted(ScalarDeriveMechanism::HkdfDerive),
            6 => DeriveEntry::Accepted(ScalarDeriveMechanism::HkdfData),
            7 => DeriveEntry::Accepted(ScalarDeriveMechanism::ConcatBaseAndKey),
            _ => DeriveEntry::Unavailable,
        };
        let derive_ok = row.action != OBJECT_ACTION_DERIVE
            || authorize_derive_return(derive_entry, rv, mech_status, mech);
        // Unrolled two-slot protocol: arrays and loop-carried indices
        // spill past the 64-byte helper frame, while straight-line
        // scalars stay in registers. Both retained pointers are
        // validated before either read; the alias rule consumes them
        // before the observed words overwrite them below.
        let mut flags = 0u32;
        let (gated0, mut status0) = slot_gate(row.result_args[0], row.action, derive_ok);
        if row.action == OBJECT_ACTION_DERIVE && !derive_ok && row.result_args[0] != ARG_NONE {
            flags |= object_flag::UNAVAILABLE_RESULT;
        }
        let (gated1, mut status1) = slot_gate(row.result_args[1], row.action, derive_ok);
        if row.action == OBJECT_ACTION_DERIVE && !derive_ok && row.result_args[1] != ARG_NONE {
            flags |= object_flag::UNAVAILABLE_RESULT;
        }
        let (mut word0, mut word1) = (0u64, 0u64);
        if gated0 || gated1 {
            if rv != 0 {
                if gated0 {
                    status0 = handle_status::PROTOCOL_UNAVAILABLE;
                }
                if gated1 {
                    status1 = handle_status::PROTOCOL_UNAVAILABLE;
                }
            } else {
                let ptr0 = side.result_ptrs[0];
                let ptr1 = side.result_ptrs[1];
                let mut readable0 = false;
                let mut readable1 = false;
                if gated0 {
                    let (ok, span) = slot_span(ptr0, layout);
                    readable0 = ok;
                    if !ok {
                        status0 = span;
                    }
                }
                if gated1 {
                    let (ok, span) = slot_span(ptr1, layout);
                    readable1 = ok;
                    if !ok {
                        status1 = span;
                    }
                }
                let w = layout.word_bytes() as u64;
                if readable0 && readable1 && spans_overlap(ptr0, w, ptr1, w) {
                    status0 = handle_status::ALIAS;
                    status1 = handle_status::ALIAS;
                    flags |= object_flag::ALIAS;
                } else {
                    if readable0 {
                        let (status, word) = slot_word(ptr0, layout, &mut reader);
                        status0 = status;
                        word0 = word;
                    }
                    if readable1 {
                        let (status, word) = slot_word(ptr1, layout, &mut reader);
                        status1 = status;
                        word1 = word;
                    }
                    if status0 == handle_status::VALUE
                        && status1 == handle_status::VALUE
                        && word0 == word1
                    {
                        status0 = handle_status::DUPLICATE;
                        status1 = handle_status::DUPLICATE;
                        word0 = 0;
                        word1 = 0;
                        flags |= object_flag::DUPLICATE_RESULT;
                    }
                    if gated0
                        && gated1
                        && u32::from(status0 == handle_status::VALUE)
                            + u32::from(status1 == handle_status::VALUE)
                            == 1
                    {
                        flags |= object_flag::PARTIAL_RESULT;
                    }
                }
            }
        }
        // SAFETY: a validated live map row on BPF (a caller-owned row on
        // host); these fields are ours. The retained pointers are
        // overwritten with the observed handle words (zero for non-value
        // statuses), which emission reads; the cross-checks above already
        // consumed the retained pointers.
        unsafe {
            core::ptr::addr_of_mut!(side.result_ptrs).write([word0, word1]);
            core::ptr::addr_of_mut!(side.result_statuses).write([status0, status1]);
            let old = core::ptr::addr_of!(side.flags).read();
            core::ptr::addr_of_mut!(side.flags).write(old | flags as u16);
        }
    }
    // SAFETY: a validated live map row on BPF (a caller-owned row on host);
    // the phase byte is ours.
    unsafe {
        core::ptr::addr_of_mut!(side.phase).write(3);
    }
    true
}

/// Production emission adapter body: fill the reserved 240-byte object
/// tail in place from the RETURNING side row. Zeroes the whole tail first
/// (every reserved word, the Find section and the result list stay zero
/// unless their family helper fills them), then copies header, handles and
/// statuses and marks never-inspected request lists honestly. False only on
/// custody failure, never on a finite per-field status. Performs no target
/// reads (hence no reader and no continuity gate: it runs only after a
/// joined fill).
///
/// # Safety
///
/// `tail` must be an exclusively owned writable tail (the reserved ring
/// tail on BPF, a caller-owned row on host).
#[inline(always)]
pub unsafe fn adapter_tail_fill(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
) -> bool {
    if tail.is_null() {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 3 || side.descriptor_index != descriptor {
        return false;
    }
    let Some(row) = row else {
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
    // SAFETY: `tail` is the exclusively owned reserved tail; `side` is a
    // validated live map row whose fields are ours to read.
    //
    // Unrolled volatile stores on purpose: any optimizable zeroing
    // sequence (a loop, or even straight-line stores) lowers to memset
    // calls, and the kernel floors every subprogram on the call path at
    // 32 bytes (check_max_stack_depth), so each call level costs budget
    // this helper does not have. Volatile keeps it leaf-flat.
    unsafe {
        let words = tail.cast::<u64>();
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
        core::ptr::addr_of_mut!((*tail).version).write(1);
        core::ptr::addr_of_mut!((*tail).bytes).write(240);
        core::ptr::addr_of_mut!((*tail).descriptor_index).write(descriptor);
        core::ptr::addr_of_mut!((*tail).flags).write(u32::from(side.flags) & OBJECT_FLAGS_MASK);
        core::ptr::addr_of_mut!((*tail).layout).write(side.layout);
        core::ptr::addr_of_mut!((*tail).action).write(row.action);
        core::ptr::addr_of_mut!((*tail).entry_derive).write(side.derive);
        core::ptr::addr_of_mut!((*tail).input_handles).write(side.inputs);
        core::ptr::addr_of_mut!((*tail).input_status).write(side.input_statuses);
        if row.action == OBJECT_ACTION_FIND {
            // Precondition (b): Find result_ptrs[0] holds the array base,
            // never a handle. The single-handle result cell is pinned to
            // the constant unavailable cell; Find facts live in the Find
            // section that the Find adapter fills next.
            core::ptr::addr_of_mut!((*tail).result_handles).write([0, 0]);
            core::ptr::addr_of_mut!((*tail).result_status)
                .write([handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT]);
        } else {
            core::ptr::addr_of_mut!((*tail).result_handles).write(side.result_ptrs);
            core::ptr::addr_of_mut!((*tail).result_status).write(side.result_statuses);
        }
    }
    // Entry's inspected lists pass through; refused pairs already
    // carry their honest uninspected marking from the entry store.
    // Absent pairs stay all-zero. Under the stub build entry stored
    // nothing, so present pairs are marked uninspected here rather
    // than passing allocated-zero lists through as inspected.
    let mut p = 0;
    while p < 2 {
        let present =
            row.template_args[2 * p] != ARG_NONE && row.template_args[2 * p + 1] != ARG_NONE;
        if present {
            // SAFETY: `tail` is ours; `side` is a validated live map row.
            unsafe {
                let dst = core::ptr::addr_of_mut!((*tail).requested[p]);
                dst.write(side.requested[p]);
                if !ATTRIBUTE_CAPTURE_WIRED {
                    core::ptr::addr_of_mut!((*dst).flags).write(OBJECT_ATTR_LIST_UNINSPECTED);
                }
            }
        }
        p += 1;
    }
    // Get result lists are return-inspected only, so a Get tail marks
    // its result list uninspected until the Get emission establishes
    // inspected results (or keeps the marking on a refused return).
    if row.action == OBJECT_ACTION_GET {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            let dst = core::ptr::addr_of_mut!((*tail).result_attributes);
            core::ptr::addr_of_mut!((*dst).flags).write(OBJECT_ATTR_LIST_UNINSPECTED);
        }
    }
    true
}

// Zero the streamed Find cells after a late refusal (changed count or
// address overflow): the section keeps only its flag byte. Always
// inlined: it must not cost the return chain another level.
#[inline(always)]
unsafe fn zero_find_cells(tail: *mut ObjectCallWire) {
    // SAFETY: the caller holds the exclusively owned reserved tail.
    //
    // Unrolled volatile stores like the tail zeroing above: any
    // optimizable zeroing here lowers to memset calls that cost the
    // return call chain a 32-byte level each, and this helper's caller
    // has no budget for it.
    unsafe {
        core::ptr::addr_of_mut!((*tail).find_handles[0]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[1]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[2]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[3]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[4]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[5]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[6]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_handles[7]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[0]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[1]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[2]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[3]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[4]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[5]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[6]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_status[7]).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_len).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).find_valid).write_volatile(0);
    }
}

/// Production Find emission adapter body: refuse before any read unless
/// continuity joined, then stream the bounded Find protocol straight into
/// the reserved tail, mirroring `capture_find_return` without its 8-word
/// stack array. Non-Find families succeed trivially. Every refusal
/// leaves the zeroed section with only its flag byte set; a changed
/// count re-zeroes the streamed cells.
///
/// # Safety
///
/// `tail` must be an exclusively owned writable tail (the reserved ring
/// tail on BPF, a caller-owned row on host).
#[inline(always)]
// Eight scalar parameters map 1:1 to the BPF wrapper's register-passed
// arguments; bundling them into a struct would risk wrapper stack the
// 512-byte return chain does not have.
#[allow(clippy::too_many_arguments)]
pub unsafe fn adapter_emit_find(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    rv: u64,
    joined: bool,
    mut reader: impl crate::WordReader,
) -> bool {
    // H7-E1 enforcement inside the executed flow: refused continuity reads
    // nothing, however the adapter was reached.
    if !joined {
        return false;
    }
    if tail.is_null() {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 3 || side.descriptor_index != descriptor {
        return false;
    }
    let Some(row) = row else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1) {
        return false;
    }
    if row.action != OBJECT_ACTION_FIND {
        return true;
    }
    if rv != 0 {
        return true;
    }
    let count_ptr = side.find_count_ptr;
    if count_ptr == 0 || target_word_end(count_ptr, layout).is_none() {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_COUNT);
        }
        return true;
    }
    let count = match reader.read_word(count_ptr, layout) {
        Ok(count) => count,
        Err(()) => {
            // SAFETY: `tail` is the exclusively owned reserved tail.
            unsafe {
                core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_COUNT);
            }
            return true;
        }
    };
    if layout == LinuxLayout::Ilp32 && count > u64::from(u32::MAX) {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_COUNT);
        }
        return true;
    }
    if count > side.find_capacity {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_COUNT);
        }
        return true;
    }
    // `count * W` with overflow refusal. A checked 64-bit multiply
    // lowers to a widening multiply BPF cannot link (`__multi3`), so
    // shift: the target word is 8 (LP64) or 4 (ILP32) bytes wide.
    let shift: u32 = match layout {
        LinuxLayout::Lp64 => 3,
        LinuxLayout::Ilp32 => 2,
    };
    let array_ptr = side.result_ptrs[0];
    if count > (u64::MAX >> shift) {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_SPAN);
        }
        return true;
    }
    let array_len = count << shift;
    if validate_target_span(array_ptr, array_len, layout).is_none() {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_SPAN);
        }
        return true;
    }
    if spans_overlap(array_ptr, array_len, count_ptr, 1u64 << shift) {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::COUNT_ALIAS);
        }
        return true;
    }
    let take = if count > 8 { 8u64 } else { count };
    let mut flags = 0u8;
    if count > 8 {
        flags |= find_flag::TRUNCATED;
    }
    let mut i = 0u64;
    while i < take {
        let Some(addr) = array_ptr.checked_add(i << shift) else {
            // SAFETY: `tail` is ours; zero the streamed prefix, keep flags.
            unsafe {
                zero_find_cells(tail);
                core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::INVALID_SPAN);
            }
            return true;
        };
        // SAFETY: `tail` is the exclusively owned reserved tail; `i` is
        // bounded by `take <= 8`.
        unsafe {
            match reader.read_word(addr, layout) {
                Err(()) => {
                    core::ptr::addr_of_mut!((*tail).find_status[i as usize])
                        .write(handle_status::UNREADABLE);
                    flags |= find_flag::UNREADABLE_ELEMENT;
                }
                Ok(0) => {
                    core::ptr::addr_of_mut!((*tail).find_status[i as usize])
                        .write(handle_status::INVALID_ZERO);
                }
                Ok(word) => {
                    if layout == LinuxLayout::Ilp32 && word > u64::from(u32::MAX) {
                        core::ptr::addr_of_mut!((*tail).find_status[i as usize])
                            .write(handle_status::INVALID_SPAN);
                    } else {
                        core::ptr::addr_of_mut!((*tail).find_status[i as usize])
                            .write(handle_status::VALUE);
                        core::ptr::addr_of_mut!((*tail).find_handles[i as usize]).write(word);
                    }
                }
            }
        }
        i += 1;
    }
    match reader.read_word(count_ptr, layout) {
        Ok(stable) if stable == count => (),
        _ => {
            // SAFETY: `tail` is ours; the changed count discards the batch.
            unsafe {
                zero_find_cells(tail);
                core::ptr::addr_of_mut!((*tail).find_flags).write(find_flag::CHANGED_COUNT);
            }
            return true;
        }
    }
    // SAFETY: `tail` is the exclusively owned reserved tail.
    unsafe {
        core::ptr::addr_of_mut!((*tail).find_len).write(take as u8);
        core::ptr::addr_of_mut!((*tail).find_flags).write(flags);
        core::ptr::addr_of_mut!((*tail).find_valid).write(1);
    }
    true
}

/// Production Get emission adapter body (H7-E4): establish inspected Get
/// results from the side row's retained entry state and stream them into
/// the reserved tail's result list. Mirrors `adapter_emit_find`: refuse
/// before any read unless continuity joined, then emit. Non-Get families
/// succeed trivially (their result list stays zero); return values
/// outside the Get acceptance set keep the tail's UNINSPECTED marking.
/// The seam writes the list; its flag contributions merge into the tail
/// flags.
///
/// # Safety
///
/// `tail` must be an exclusively owned writable tail (the reserved ring
/// tail on BPF, a caller-owned row on host).
#[inline(always)]
// Closure plus scalar parameters map 1:1 to the BPF wrapper's
// register-passed arguments (see `adapter_emit_find`).
#[allow(clippy::too_many_arguments)]
pub unsafe fn adapter_emit_get_attributes(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    rv: u64,
    joined: bool,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> bool {
    // H7-E1 enforcement inside the executed flow: refused continuity reads
    // nothing, however the adapter was reached.
    if !joined {
        return false;
    }
    if tail.is_null() {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 3 || side.descriptor_index != descriptor {
        return false;
    }
    let Some(row) = row else {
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
    if row.action != OBJECT_ACTION_GET {
        return true;
    }
    if !return_accepts_get_results(rv) {
        return true;
    }
    // Shut gate: the stub build establishes no Get results; the tail
    // keeps the UNINSPECTED marking the fill wrote. Direct seam tests
    // execute the decoder itself.
    if !ATTRIBUTE_CAPTURE_WIRED {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            (*tail).result_attributes.flags = OBJECT_ATTR_LIST_UNINSPECTED;
        }
        return true;
    }
    // Authority from the adapter's own custody plus the threaded verdict:
    // the side row is live, the fill advanced it to RETURNING, and the
    // root joined continuity — the same trust the fill adapter places in
    // `joined`.
    let contributed = production_capture_get_return(
        side,
        rv,
        ReturnAuthority::AUTHORIZED,
        layout,
        // SAFETY: `tail` is the exclusively owned reserved tail; the
        // result list is ours (zeroed by the tail fill, marked for Get).
        unsafe { &mut (*tail).result_attributes },
        &mut reader,
        &mut read_bytes,
    );
    if contributed != 0 {
        // SAFETY: `tail` is ours.
        unsafe {
            let old = core::ptr::addr_of!((*tail).flags).read();
            core::ptr::addr_of_mut!((*tail).flags).write(old | contributed);
        }
    }
    true
}

/// Production emission-finalize verdict: the reserved record submits
/// only when emission succeeded AND the retirement settled; any failure
/// discards and faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmissionOutcome {
    pub submitted: bool,
    pub faulted: bool,
}

/// Production emission cleanup decision (H7-E2): the retirement runs
/// INDEPENDENTLY of emission success — a failed fill/emission still
/// retires owned state — and the record submits only when both hold.
/// `remove` performs the checked ownership removal (true = retired).
/// The BPF return root is a thin caller; the host G03 suite executes
/// this same function with an instrumented removal. `#[inline(always)]`
/// keeps the return call-chain frames identical (pinned by
/// `object_producer_compiled_frames_are_bounded`).
#[inline(always)]
pub fn emission_finalize(emitted: bool, remove: impl FnOnce() -> bool) -> EmissionOutcome {
    // H7-E2 enforcement inside the executed flow: no short-circuit past
    // the removal. `emitted && remove()` would skip cleanup on emission
    // failure; the G03 decision test fails that mutant (zero attempts on
    // the emitted=false cells).
    let retired = remove();
    if !emitted || !retired {
        EmissionOutcome {
            submitted: false,
            faulted: true,
        }
    } else {
        EmissionOutcome {
            submitted: true,
            faulted: false,
        }
    }
}

/// Outcome of retaining an ordinary return after its object join refused.
/// This is a private producer decision, not a wire value or a join grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusedBaseOutcome {
    RetirementFailed,
    OutputFailed,
    Emitted,
}

/// Retire the START exactly once and fault object continuity before copying
/// the already initialized ordinary base. A failed retirement cannot emit a
/// duplicate-capable return. The caller still owns its object reservation
/// through this call and must discard it afterwards on every outcome.
#[inline(always)]
pub fn preserve_refused_base(
    remove: impl FnOnce() -> bool,
    fault: impl FnOnce(),
    output_base: impl FnOnce() -> bool,
) -> RefusedBaseOutcome {
    let retired = remove();
    fault();
    if !retired {
        RefusedBaseOutcome::RetirementFailed
    } else if output_base() {
        RefusedBaseOutcome::Emitted
    } else {
        RefusedBaseOutcome::OutputFailed
    }
}

/// Refused-join accounting shared by every gated return arm: the outcome
/// decides which counter names the refusal. Returns
/// `(unmatched, semantic)`. A failed START retirement is genuinely a
/// return without a recorded start and always bumps unmatched. A retired
/// start with a refused join is a matched return whose object detail was
/// withheld: it bumps semantic capture (the call was observed and its
/// ordinary base emitted) when `predicate_counts`, and stays silent
/// otherwise (never-active continuity). Ring loss stays
/// `OutputFailed`-only in the caller.
#[inline(always)]
pub fn refused_join_accounting(
    outcome: RefusedBaseOutcome,
    predicate_counts: bool,
) -> (bool, bool) {
    if outcome == RefusedBaseOutcome::RetirementFailed {
        (true, false)
    } else {
        (false, predicate_counts)
    }
}

/// Production entry attribute-inspection path (H7-E4 seam).
///
/// Inspects one authorized creation-template pair and populates `out`
/// with the inspected list. Called by `adapter_attributes_entry`, which
/// passes the side row's pair list, so the inspected outcome lands in
/// production entry state — never hand-written by callers. The list is
/// written in place (no 40-byte outcome crosses the BPF entry stack).
/// Returns the inspection's `object_flag` contributions for the adapter
/// to merge into the side flags.
///
/// Uses bounded selector-first header rescans for all stated-span alias
/// checks, followed by one value read and a stable header recheck.
#[inline(always)]
pub fn production_inspect_request_template(
    template_ptr: u64,
    count: u64,
    peer: Option<(u64, u64)>,
    layout: LinuxLayout,
    out: &mut ObjectAttributeListWire,
    reader: impl crate::WordReader,
    read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u32 {
    crate::object_capture::inspect_request_template_into(
        template_ptr,
        count,
        peer,
        layout,
        out,
        reader,
        read_bytes,
    )
}

/// Production GetAttributeValue entry path (H7-E4 seam).
///
/// Retains selected entry-header facts directly into the side row
/// (`get_template_base`, `inspected_header_end`, `slots`,
/// `get_inspected`). Called by `adapter_attributes_entry` for the Get
/// family. Retention writes go straight to the side row: the 216-byte
/// `GetEntryState` never materializes on the BPF entry path (it cannot
/// fit the 512 B chain), so the seam takes the side row itself. Host
/// oracles keep using `GetEntryState`; the G05 sim bridges it.
///
/// Retained slots pack densely; the return path derives their count from
/// the leading selected-slot prefix. The four entry-list flags occupy
/// private side bits8–11 and are masked out of every public tail copy.
#[inline(always)]
pub fn production_capture_get_entry(
    template_ptr: u64,
    count: u64,
    layout: LinuxLayout,
    side: &mut ObjectStart,
    reader: impl crate::WordReader,
) -> GetEntryVerdict {
    crate::object_capture::capture_get_entry_into(template_ptr, count, layout, side, reader)
}

/// Production GetAttributeValue return path (H7-E4 seam).
///
/// Establishes inspected Get results from the side row's retained entry
/// state and populates the emitted result list `out` (the reserved
/// tail's list, via `adapter_emit_get_attributes`). The side row arrives
/// by reference: no capture state is rebuilt on BPF. Returns the
/// inspection's `object_flag` contributions for the adapter to merge
/// into the tail flags.
///
/// Reads the side row immutably, checks every retained entry capacity for
/// aliases, then classifies one approved value and rechecks its header.
/// Failed acquisition keeps the tail fill's marked-only list.
#[inline(always)]
pub fn production_capture_get_return(
    side: &ObjectStart,
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    out: &mut ObjectAttributeListWire,
    reader: impl crate::WordReader,
    read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u32 {
    crate::object_capture::capture_get_return_into(
        side, rv, authority, layout, out, reader, read_bytes,
    )
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn refused_base_requires_retirement_and_fault_before_output() {
        use core::cell::Cell;
        for (retired, output_ok, expected) in [
            (true, true, RefusedBaseOutcome::Emitted),
            (true, false, RefusedBaseOutcome::OutputFailed),
            (false, true, RefusedBaseOutcome::RetirementFailed),
            (false, false, RefusedBaseOutcome::RetirementFailed),
        ] {
            let stage = Cell::new(0);
            let outcome = preserve_refused_base(
                || {
                    assert_eq!(stage.replace(1), 0);
                    retired
                },
                || assert_eq!(stage.replace(2), 1),
                || {
                    assert_eq!(stage.replace(3), 2);
                    output_ok
                },
            );
            assert_eq!(outcome, expected);
            assert_eq!(stage.get(), if retired { 3 } else { 2 });
        }
    }

    /// One scripted entry-argument table plus fetch/read spies for the
    /// KEM entry adapter. Register fetches resolve from `args`;
    /// `reads` logs every target-word address in order.
    struct KemSpy {
        args: [(u8, Option<u64>); 7],
        fetches: Vec<u8>,
        reads: Vec<u64>,
        cell: Result<u64, ()>,
    }

    impl KemSpy {
        fn new(args: [(u8, Option<u64>); 7], cell: Result<u64, ()>) -> Self {
            Self {
                args,
                fetches: Vec::new(),
                reads: Vec::new(),
                cell,
            }
        }

        /// Run the entry adapter with fetch/read closures over
        /// disjoint spy fields, so the two `FnMut` borrows coexist.
        /// AArch64 arm: SysV-shaped source (stack address plus
        /// recorded read) through the closure the ARM adapter takes.
        #[cfg(bpf_target_arch = "aarch64")]
        #[allow(clippy::too_many_arguments)]
        fn run(
            &mut self,
            side: Option<&mut ObjectStart>,
            descriptor: u32,
            row: Option<&ObjectDescriptorWire>,
            layout: LinuxLayout,
            stack_pointer: u64,
            kem_wired: bool,
            output_non_null: bool,
            null_cancel: bool,
        ) -> bool {
            let args = &self.args;
            let cell = self.cell;
            let fetches = &mut self.fetches;
            let reads = &mut self.reads;
            let mut fetch = |index: u8| {
                fetches.push(index);
                args.iter()
                    .find(|(slot, _)| *slot == index)
                    .and_then(|(_, value)| *value)
            };
            let mut fetch_arg7 = || {
                row.and_then(|r| {
                    crate::object_wire::object_result_arg7_address(r, stack_pointer, layout)
                })
                .map(|address| {
                    reads.push(address);
                    cell.ok()
                })
            };
            adapter_kem_entry(
                side,
                descriptor,
                row,
                layout,
                &mut fetch_arg7,
                kem_wired,
                output_non_null,
                null_cancel,
                &mut fetch,
            )
        }

        /// Run the entry adapter with fetch/read closures over
        /// disjoint spy fields, so the two `FnMut` borrows coexist.
        #[cfg(not(bpf_target_arch = "aarch64"))]
        #[allow(clippy::too_many_arguments)]
        fn run(
            &mut self,
            side: Option<&mut ObjectStart>,
            descriptor: u32,
            row: Option<&ObjectDescriptorWire>,
            layout: LinuxLayout,
            stack_pointer: u64,
            kem_wired: bool,
            output_non_null: bool,
            null_cancel: bool,
        ) -> bool {
            let args = &self.args;
            let cell = self.cell;
            let fetches = &mut self.fetches;
            let reads = &mut self.reads;
            let mut fetch = |index: u8| {
                fetches.push(index);
                args.iter()
                    .find(|(slot, _)| *slot == index)
                    .and_then(|(_, value)| *value)
            };
            let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
                reads.push(address);
                cell
            });
            adapter_kem_entry(
                side,
                descriptor,
                row,
                layout,
                stack_pointer,
                kem_wired,
                output_non_null,
                null_cancel,
                &mut fetch,
                read,
            )
        }

        /// ARM-source variant: the arg-7 value arrives canned (an X7
        /// register value), recording each source call; no stack
        /// address computes and no word read lands in `reads`.
        #[cfg(bpf_target_arch = "aarch64")]
        #[allow(clippy::too_many_arguments)]
        fn run_canned(
            &mut self,
            side: Option<&mut ObjectStart>,
            descriptor: u32,
            row: Option<&ObjectDescriptorWire>,
            layout: LinuxLayout,
            canned: Option<Option<u64>>,
            calls: &mut u32,
            kem_wired: bool,
            output_non_null: bool,
            null_cancel: bool,
        ) -> bool {
            let args = &self.args;
            let fetches = &mut self.fetches;
            let mut fetch = |index: u8| {
                fetches.push(index);
                args.iter()
                    .find(|(slot, _)| *slot == index)
                    .and_then(|(_, value)| *value)
            };
            let mut fetch_arg7 = || {
                *calls += 1;
                canned
            };
            adapter_kem_entry(
                side,
                descriptor,
                row,
                layout,
                &mut fetch_arg7,
                kem_wired,
                output_non_null,
                null_cancel,
                &mut fetch,
            )
        }
    }

    fn kem_row(encapsulate: bool) -> ObjectDescriptorWire {
        crate::object_wire::canonical_object_wire(if encapsulate { 92 } else { 93 })
    }

    fn kem_descriptor(encapsulate: bool) -> u32 {
        if encapsulate {
            93
        } else {
            94
        }
    }

    // Design "Named result access" matrix, ARM source: argument-7
    // source-fetch counts per action and build, with the value
    // arriving canned (an X7 register value) instead of from the
    // stack. Zero-count cells also prove laziness: the source is
    // never touched before the adapter's guards pass, and no word
    // read lands in `reads` on any ARM path. Native-ARM only: it
    // drives the ARM adapter arm through `run_canned`.
    #[cfg(bpf_target_arch = "aarch64")]
    #[test]
    fn kem_entry_arm_source_fetch_counts_match_the_matrix() {
        struct Case {
            encapsulate: bool,
            kem_wired: bool,
            output_non_null: bool,
            want_calls: u32,
            want_ok: bool,
        }
        let cases = [
            // EncapsulateKey, positively non-null output: one fetch.
            Case {
                encapsulate: true,
                kem_wired: true,
                output_non_null: true,
                want_calls: 1,
                want_ok: true,
            },
            // EncapsulateKey query (null output): zero; the input
            // acquisition stays.
            Case {
                encapsulate: true,
                kem_wired: true,
                output_non_null: false,
                want_calls: 0,
                want_ok: true,
            },
            // DecapsulateKey: one fetch either way.
            Case {
                encapsulate: false,
                kem_wired: true,
                output_non_null: true,
                want_calls: 1,
                want_ok: true,
            },
            Case {
                encapsulate: false,
                kem_wired: true,
                output_non_null: false,
                want_calls: 1,
                want_ok: true,
            },
            // P0: zero KEM input and result acquisitions.
            Case {
                encapsulate: true,
                kem_wired: false,
                output_non_null: true,
                want_calls: 0,
                want_ok: true,
            },
            Case {
                encapsulate: false,
                kem_wired: false,
                output_non_null: true,
                want_calls: 0,
                want_ok: true,
            },
        ];
        for case in cases {
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let row = kem_row(case.encapsulate);
            let mut calls = 0u32;
            let ok = spy.run_canned(
                Some(&mut side),
                kem_descriptor(case.encapsulate),
                Some(&row),
                LinuxLayout::Lp64,
                Some(Some(0x7000)),
                &mut calls,
                case.kem_wired,
                case.output_non_null,
                false,
            );
            assert_eq!(
                ok, case.want_ok,
                "encap={} wired={} nonnull={}",
                case.encapsulate, case.kem_wired, case.output_non_null
            );
            assert_eq!(
                calls, case.want_calls,
                "encap={} wired={} nonnull={}",
                case.encapsulate, case.kem_wired, case.output_non_null
            );
            assert!(spy.reads.is_empty(), "ARM source reads no stack words");
            if case.want_calls == 1 {
                assert_eq!(side.result_ptrs, [0x7000, 0]);
            }
        }
        // A refused source abandons loudly; a failed read retains
        // zeros for the return span check.
        for (canned, want_ok, want_ptrs) in [(None, false, [0, 0]), (Some(None), true, [0, 0])] {
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let row = kem_row(true);
            let mut calls = 0u32;
            let ok = spy.run_canned(
                Some(&mut side),
                kem_descriptor(true),
                Some(&row),
                LinuxLayout::Lp64,
                canned,
                &mut calls,
                true,
                true,
                false,
            );
            assert_eq!(ok, want_ok);
            assert_eq!(calls, 1);
            assert_eq!(side.result_ptrs, want_ptrs);
        }
        // Malformed rows and non-KEM actions never reach the source.
        let mut bad = kem_row(true);
        bad.result_args = [6, crate::ARG_NONE];
        for row in [bad, crate::object_wire::canonical_object_wire(20)] {
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let descriptor = row.function + 1;
            let mut calls = 0u32;
            spy.run_canned(
                Some(&mut side),
                descriptor,
                Some(&row),
                LinuxLayout::Lp64,
                Some(Some(0x7000)),
                &mut calls,
                true,
                true,
                false,
            );
            assert_eq!(calls, 0);
            assert!(spy.reads.is_empty());
        }
    }

    // Mutation caught: a KEM input/result acquisition outside FULL, a
    // template-pointee read, or a retained result on a refused path.
    #[test]
    fn kem_entry_acquires_input_and_result_on_healthy_full_call() {
        use crate::object_capture::handle_status as hst;
        for encapsulate in [true, false] {
            for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
                let w = layout.word_bytes() as u64;
                let sp = 0x1000u64;
                let arg7 = if layout == LinuxLayout::Lp64 {
                    sp + 16
                } else {
                    sp + 32
                };
                // Disjoint guard spans: template header at 0x5000 (2
                // slots), length cell at 0x6000, result cell at 0x7000.
                let template = 0x5000u64;
                let length_cell = 0x6000u64;
                let cell = 0x7000u64;
                let mut spy = KemSpy::new(
                    [
                        (2, Some(0x1111)),
                        (3, Some(template)),
                        (4, Some(2)),
                        (5, Some(0x8000)),
                        (6, Some(length_cell)),
                        (7, None),
                        (0, None),
                    ],
                    Ok(cell),
                );
                let mut side = ObjectStart::default();
                let row = kem_row(encapsulate);
                assert!(spy.run(
                    Some(&mut side),
                    kem_descriptor(encapsulate),
                    Some(&row),
                    layout,
                    sp,
                    true,
                    true,
                    false,
                ));
                assert_eq!(side.inputs, [0x1111, 0]);
                assert_eq!(side.input_statuses, [hst::VALUE, hst::ABSENT]);
                assert_eq!(side.result_ptrs, [cell, 0]);
                assert_eq!(side.flags, 0);
                // Decap never fetches the scalar arg 6; encap fetches
                // the length-cell address as span-guard evidence only.
                // Both fetch the ciphertext base as the final guard.
                if encapsulate {
                    assert_eq!(spy.fetches, vec![2, 3, 4, 6, 5]);
                } else {
                    assert_eq!(spy.fetches, vec![2, 3, 4, 5]);
                }
                // Exactly one target read: the arg-7 stack slot. No
                // template header/value, ciphertext or length value.
                assert_eq!(spy.reads, vec![arg7]);
                assert_eq!(w, if layout == LinuxLayout::Lp64 { 8 } else { 4 });
            }
        }
    }

    // Mutation caught: a P0 KEM input or result-pointer acquisition.
    // The gate is a runtime parameter so both branches run here; the
    // BPF wrapper passes the build's KEM_CAPTURE_WIRED constant.
    #[test]
    fn kem_entry_p0_gate_refuses_before_any_fetch() {
        use crate::object_capture::handle_status as hst;
        for encapsulate in [true, false] {
            for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
                let mut spy = KemSpy::new(
                    [
                        (2, Some(0x1111)),
                        (3, Some(0x5000)),
                        (4, Some(2)),
                        (5, Some(0x8000)),
                        (6, Some(0x6000)),
                        (7, None),
                        (0, None),
                    ],
                    Ok(0x7000),
                );
                let mut side = ObjectStart::default();
                let row = kem_row(encapsulate);
                assert!(spy.run(
                    Some(&mut side),
                    kem_descriptor(encapsulate),
                    Some(&row),
                    layout,
                    0x1000,
                    false,
                    true,
                    false,
                ));
                assert!(spy.fetches.is_empty());
                assert!(spy.reads.is_empty());
                assert_eq!(side.inputs, [0, 0]);
                assert_eq!(
                    side.input_statuses,
                    [hst::PROTOCOL_UNAVAILABLE, hst::ABSENT]
                );
                assert_eq!(side.result_ptrs, [0, 0]);
            }
        }
    }

    // Mutation caught: a retained result pointer (or an arg-7 read)
    // on an encapsulation query shape. The input scalar stays
    // acquired; output authority alone is refused.
    #[test]
    fn kem_entry_query_shape_retains_no_result_pointer() {
        use crate::object_capture::handle_status as hst;
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let row = kem_row(true);
            assert!(spy.run(
                Some(&mut side),
                kem_descriptor(true),
                Some(&row),
                layout,
                0x1000,
                true,
                false,
                false,
            ));
            assert_eq!(side.inputs, [0x1111, 0]);
            assert_eq!(side.input_statuses, [hst::VALUE, hst::ABSENT]);
            assert_eq!(side.result_ptrs, [0, 0]);
            assert_eq!(spy.fetches, vec![2]);
            assert!(spy.reads.is_empty());
            // Decap has no query shape: a negative output verdict
            // still retains (the scalar arg 6 is never consulted).
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(9)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let row = kem_row(false);
            assert!(spy.run(
                Some(&mut side),
                kem_descriptor(false),
                Some(&row),
                layout,
                0x1000,
                true,
                false,
                false,
            ));
            assert_eq!(side.result_ptrs, [0x7000, 0]);
            assert_eq!(spy.fetches, vec![2, 3, 4, 5]);
        }
    }

    // Mutation caught: a retained result on an overlapping template
    // header or length cell, on unavailable guard bounds, or on an
    // unreadable arg-7 stack word.
    #[test]
    fn kem_entry_span_and_cell_refusals_withhold_output() {
        use crate::object_capture::handle_status as hst;
        // (template ptr, count, length cell, stack cell, retain?)
        // Result cell at 0x7000 (LP64 words); template header two
        // slots (48 bytes) unless noted.
        for (variant, (template, count, length_cell, stack_cell, retain, reads)) in [
            // Template header overlap withholds.
            (
                Some(0x6FF0u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                false,
                1usize,
            ),
            // Template count overflow withholds (bound unavailable).
            (
                Some(0x5000u64),
                Some(u64::MAX),
                Some(0x6000u64),
                Ok(0x7000u64),
                false,
                1,
            ),
            // Unreadable template words withhold (bound unavailable).
            (None, Some(2u64), Some(0x6000u64), Ok(0x7000u64), false, 1),
            (
                Some(0x5000u64),
                None,
                Some(0x6000u64),
                Ok(0x7000u64),
                false,
                1,
            ),
            // Length-cell overlap withholds.
            (
                Some(0x5000u64),
                Some(2u64),
                Some(0x7004u64),
                Ok(0x7000u64),
                false,
                1,
            ),
            // Unreadable length-cell address withholds.
            (Some(0x5000u64), Some(2u64), None, Ok(0x7000u64), false, 1),
            // NULL length cell has no span: healthy retention.
            (
                Some(0x5000u64),
                Some(2u64),
                Some(0u64),
                Ok(0x7000u64),
                true,
                1,
            ),
            // Empty template authorizes no span: healthy retention.
            (
                Some(0x5000u64),
                Some(0u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                1,
            ),
            // Over-cap template count still guards by arithmetic alone:
            // no reads, healthy retention when disjoint.
            (
                Some(0x5000u64),
                Some(9u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                1,
            ),
            // Malformed template span (null base, nonzero count)
            // withholds: the required bound is unusable.
            (
                Some(0u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                false,
                1,
            ),
            // Unreadable arg-7 stack word retains nothing.
            (
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Err(()),
                false,
                1,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, template),
                    (4, count),
                    (5, Some(0x8000)),
                    (6, length_cell),
                    (7, None),
                    (0, None),
                ],
                stack_cell,
            );
            let mut side = ObjectStart::default();
            let row = kem_row(true);
            assert!(
                spy.run(
                    Some(&mut side),
                    kem_descriptor(true),
                    Some(&row),
                    LinuxLayout::Lp64,
                    0x1000,
                    true,
                    true,
                    false,
                ),
                "variant {variant}"
            );
            assert_eq!(side.inputs, [0x1111, 0], "variant {variant}");
            assert_eq!(
                side.input_statuses,
                [hst::VALUE, hst::ABSENT],
                "variant {variant}"
            );
            assert_eq!(
                side.result_ptrs,
                if retain { [0x7000, 0] } else { [0, 0] },
                "variant {variant}"
            );
            // The only target read is the arg-7 stack slot itself.
            assert_eq!(spy.reads.len(), reads, "variant {variant}");
            assert!(
                spy.reads.iter().all(|address| *address == 0x1010),
                "variant {variant}"
            );
        }
        // An invalid result-cell span retains the pointer: return
        // marks INVALID_SPAN (never reads); overlap checks need a
        // valid cell first.
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(u64::MAX),
        );
        let mut side = ObjectStart::default();
        let row = kem_row(true);
        assert!(spy.run(
            Some(&mut side),
            kem_descriptor(true),
            Some(&row),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            false,
        ));
        assert_eq!(side.result_ptrs, [u64::MAX, 0]);
        assert_eq!(spy.reads, vec![0x1010]);
        // A wrapping arg-7 stack address refuses loudly (mirrors
        // pair/unwrap retention): the invocation abandons, no read.
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = ObjectStart::default();
        let row = kem_row(true);
        assert!(!spy.run(
            Some(&mut side),
            kem_descriptor(true),
            Some(&row),
            LinuxLayout::Lp64,
            u64::MAX - 15,
            true,
            true,
            false,
        ));
        assert!(spy.reads.is_empty());
    }

    // Mutation caught: KEM input rules drifting from the entry core
    // (unreadable/zero/width/null-cancel), or a touched slot 1.
    #[test]
    fn kem_entry_inputs_mirror_the_entry_core() {
        use crate::object_capture::handle_status as hst;
        use crate::object_capture::object_flag as ofl;
        for (input, layout, status, word, flags) in [
            (
                None,
                LinuxLayout::Lp64,
                hst::UNREADABLE,
                0,
                ofl::ARG_READ_FAILURE,
            ),
            (Some(0), LinuxLayout::Lp64, hst::INVALID_ZERO, 0, 0),
            (
                Some(0x1_0000_0001),
                LinuxLayout::Ilp32,
                hst::INVALID_SPAN,
                0,
                0,
            ),
            (
                Some(u32::MAX as u64),
                LinuxLayout::Ilp32,
                hst::VALUE,
                u32::MAX as u64,
                0,
            ),
        ] {
            let mut spy = KemSpy::new(
                [
                    (2, input),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let row = kem_row(true);
            assert!(spy.run(
                Some(&mut side),
                kem_descriptor(true),
                Some(&row),
                layout,
                0x1000,
                true,
                true,
                false,
            ));
            assert_eq!(side.inputs, [word, 0]);
            assert_eq!(side.input_statuses, [status, hst::ABSENT]);
            assert_eq!(side.flags, flags as u16);
        }
        // Null-mechanism cancellation suppresses a value input in place.
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = ObjectStart::default();
        let row = kem_row(false);
        assert!(spy.run(
            Some(&mut side),
            kem_descriptor(false),
            Some(&row),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            true,
        ));
        assert_eq!(side.inputs, [0, 0]);
        assert_eq!(side.input_statuses, [hst::SUPPRESSED, hst::ABSENT]);
        assert_eq!(side.flags, ofl::NULL_MECHANISM_CANCEL as u16);
        assert_eq!(side.result_ptrs, [0x7000, 0]);
    }

    // Mutation caught: KEM handling leaking onto another family, or a
    // silently accepted row/descriptor mismatch.
    #[test]
    fn kem_entry_ignores_other_families_and_mismatches() {
        let create = crate::object_wire::canonical_object_wire(20);
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = ObjectStart {
            inputs: [0xAAAA, 0xBBBB],
            ..ObjectStart::default()
        };
        assert!(spy.run(
            Some(&mut side),
            21,
            Some(&create),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            false,
        ));
        assert!(spy.fetches.is_empty());
        assert!(spy.reads.is_empty());
        assert_eq!(side.inputs, [0xAAAA, 0xBBBB]);
        assert_eq!(side.result_ptrs, [0, 0]);
        // Custody/row failures refuse loudly without touching memory.
        let row = kem_row(true);
        for (side_none, row_none, descriptor) in
            [(true, false, 93u32), (false, true, 93), (false, false, 94)]
        {
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart::default();
            let side_ref = (!side_none).then_some(&mut side);
            let row_ref = (!row_none).then_some(&row);
            assert!(!spy.run(
                side_ref,
                descriptor,
                row_ref,
                LinuxLayout::Lp64,
                0x1000,
                true,
                true,
                false,
            ));
            assert!(spy.fetches.is_empty());
            assert!(spy.reads.is_empty());
        }
        // A KEM action with a non-KEM row shape refuses loudly.
        let mut bad = row;
        bad.result_args = [6, crate::ARG_NONE];
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = ObjectStart::default();
        assert!(!spy.run(
            Some(&mut side),
            93,
            Some(&bad),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            false,
        ));
        assert!(spy.fetches.is_empty());
        assert!(spy.reads.is_empty());
    }

    // Mutation caught: a KEM result-cell read on a refused path, a
    // pair/duplicate/partial rule firing with slot 1 absent, or a
    // bypass of the joined-continuity gate.
    #[test]
    fn kem_return_uses_single_result_protocol() {
        use crate::object_capture::handle_status as hst;
        use crate::object_capture::object_flag as ofl;
        for encapsulate in [true, false] {
            for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
                let row = kem_row(encapsulate);
                let descriptor = kem_descriptor(encapsulate);
                // Healthy CKR_OK: exactly one read at the retained
                // pointer; slot 1 stays absent; no pair flags.
                for (cell, status) in [(0x777u64, hst::VALUE), (0, hst::INVALID_ZERO)] {
                    let mut side = ObjectStart {
                        descriptor_index: descriptor,
                        phase: 2,
                        result_ptrs: [0x7000, 0],
                        ..ObjectStart::default()
                    };
                    let reads = core::cell::Cell::new(0u32);
                    let ok = adapter_fill_return(
                        Some(&mut side),
                        descriptor,
                        Some(&row),
                        0,
                        layout,
                        0,
                        0,
                        true,
                        crate::FnReader(|address, _layout| {
                            reads.set(reads.get() + 1);
                            assert_eq!(address, 0x7000);
                            Ok(cell)
                        }),
                    );
                    assert!(ok);
                    assert_eq!(reads.get(), 1);
                    assert_eq!(side.result_statuses, [status, hst::ABSENT]);
                    assert_eq!(
                        side.result_ptrs,
                        [if status == hst::VALUE { cell } else { 0 }, 0]
                    );
                    assert_eq!(
                        side.flags
                            & (ofl::ALIAS | ofl::DUPLICATE_RESULT | ofl::PARTIAL_RESULT) as u16,
                        0
                    );
                    assert_eq!(side.phase, 3);
                }
                // Unreadable cell: finite status, never a value.
                let mut side = ObjectStart {
                    descriptor_index: descriptor,
                    phase: 2,
                    result_ptrs: [0x7000, 0],
                    ..ObjectStart::default()
                };
                assert!(adapter_fill_return(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    0,
                    layout,
                    0,
                    0,
                    true,
                    crate::FnReader(|_, _| Err(())),
                ));
                assert_eq!(side.result_statuses, [hst::UNREADABLE, hst::ABSENT]);
                assert_eq!(side.result_ptrs, [0, 0]);
                // Every refused path reads nothing: non-OK RV, denied
                // continuity, null and invalid-span pointers.
                for (rv, joined, ptr) in [
                    (0x150u64, true, 0x7000u64),
                    (516u64, true, 0x7000u64),
                    (0u64, false, 0x7000u64),
                    (0u64, true, 0u64),
                    (0u64, true, u64::MAX),
                ] {
                    let mut side = ObjectStart {
                        descriptor_index: descriptor,
                        phase: 2,
                        result_ptrs: [ptr, 0],
                        ..ObjectStart::default()
                    };
                    let reads = core::cell::Cell::new(0u32);
                    let ok = adapter_fill_return(
                        Some(&mut side),
                        descriptor,
                        Some(&row),
                        rv,
                        layout,
                        0,
                        0,
                        joined,
                        crate::FnReader(|_, _| {
                            reads.set(reads.get() + 1);
                            Ok(0x777)
                        }),
                    );
                    assert_eq!(reads.get(), 0, "rv {rv:#x} joined {joined} ptr {ptr:#x}");
                    if !joined {
                        assert!(!ok);
                    } else {
                        assert!(ok);
                        let expected = if rv != 0 {
                            hst::PROTOCOL_UNAVAILABLE
                        } else if ptr == 0 {
                            hst::UNREADABLE
                        } else {
                            hst::INVALID_SPAN
                        };
                        assert_eq!(side.result_statuses, [expected, hst::ABSENT]);
                        assert_eq!(side.result_ptrs, [0, 0]);
                    }
                }
            }
        }
    }

    // R2 new-site: the BPF return decode of the three new derive
    // codes is exact — 5 authorizes only CKM_HKDF_DERIVE, 6 only
    // CKM_HKDF_DATA, 7 only CKM_CONCATENATE_BASE_AND_KEY. A matched
    // pair reads the retained result cell; a swapped pair authorizes
    // nothing (protocol-unavailable, zero reads).
    #[test]
    fn derive_return_decodes_newsite_mechanism_codes_exactly() {
        use crate::capture::MECHANISM_VALUE;
        use crate::object_capture::handle_status as hst;
        use crate::object_wire::{
            OBJECT_DERIVE_CONCAT_BASE_AND_KEY, OBJECT_DERIVE_HKDF_DATA, OBJECT_DERIVE_HKDF_DERIVE,
        };
        let descriptor = 23u32;
        let row = ObjectDescriptorWire {
            function: descriptor.wrapping_sub(1),
            input_args: [ARG_NONE; 2],
            result_args: [5, ARG_NONE],
            template_args: [ARG_NONE; 4],
            find_capacity_arg: ARG_NONE,
            find_count_arg: ARG_NONE,
            action: OBJECT_ACTION_DERIVE,
            guard: OBJECT_GUARD_SCALAR_DERIVE,
        };
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (code, mechanism, name) in [
                (OBJECT_DERIVE_HKDF_DERIVE, 0x402au64, "hkdf_derive"),
                (OBJECT_DERIVE_HKDF_DATA, 0x402bu64, "hkdf_data"),
                (
                    OBJECT_DERIVE_CONCAT_BASE_AND_KEY,
                    0x360u64,
                    "concat_base_and_key",
                ),
            ] {
                let mut side = ObjectStart {
                    descriptor_index: descriptor,
                    phase: 2,
                    derive: code,
                    result_ptrs: [0x7000, 0],
                    ..ObjectStart::default()
                };
                let reads = core::cell::Cell::new(0u32);
                let ok = adapter_fill_return(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    0,
                    layout,
                    MECHANISM_VALUE,
                    mechanism,
                    true,
                    crate::FnReader(|address, _| {
                        reads.set(reads.get() + 1);
                        assert_eq!(address, 0x7000);
                        Ok(0x777)
                    }),
                );
                assert!(ok, "{layout:?} {name}: matched fill succeeds");
                assert_eq!(reads.get(), 1, "{layout:?} {name}: one result read");
                assert_eq!(
                    side.result_statuses,
                    [hst::VALUE, hst::ABSENT],
                    "{layout:?} {name}: the matched mechanism authorizes the read"
                );
            }
            // A swapped pair authorizes nothing: entry code 5 (HKDF
            // derive) against a 0x402b return mechanism refuses with
            // zero reads, and vice versa.
            for (code, mechanism, name) in [
                (OBJECT_DERIVE_HKDF_DERIVE, 0x402bu64, "hkdf_derive/0x402b"),
                (OBJECT_DERIVE_HKDF_DATA, 0x402au64, "hkdf_data/0x402a"),
            ] {
                let mut side = ObjectStart {
                    descriptor_index: descriptor,
                    phase: 2,
                    derive: code,
                    result_ptrs: [0x7000, 0],
                    ..ObjectStart::default()
                };
                let reads = core::cell::Cell::new(0u32);
                let ok = adapter_fill_return(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    0,
                    layout,
                    MECHANISM_VALUE,
                    mechanism,
                    true,
                    crate::FnReader(|_, _| {
                        reads.set(reads.get() + 1);
                        Ok(0x777)
                    }),
                );
                assert!(ok, "{layout:?} {name}: refused fill still succeeds");
                assert_eq!(reads.get(), 0, "{layout:?} {name}: zero reads");
                assert_eq!(
                    side.result_statuses,
                    [hst::PROTOCOL_UNAVAILABLE, hst::ABSENT],
                    "{layout:?} {name}: the swapped mechanism authorizes nothing"
                );
            }
        }
    }

    // Mutation caught (M01): a KEM entry that never reaches READY
    // through the production transaction. Real native ENTRY binding
    // -> actual entry adapter -> required-side query predicate ->
    // production return -> RETURNING, for the healthy call and every
    // finite no-read refusal. The harness never repairs phase: it is
    // asserted, never written, between the two production adapters.
    // Loud failures keep ENTRY for the caller's loud cleanup.
    #[test]
    fn kem_entry_to_return_preserves_native_phase() {
        use crate::object_capture::handle_status as hst;
        // Exact native ENTRY writes (task_owner.c): descriptor,
        // action, image pair, entry stamp, OBJECT_PHASE_ENTRY.
        fn native_entry_side(descriptor: u32, action: u8) -> ObjectStart {
            ObjectStart {
                image: ImageIdentity {
                    task_cookie: 0xC0FF_EE00_C0FF_EE00,
                    exec_id: 0xE9EC_1D00_E9EC_1D00,
                },
                entry_ns: 0x1111_2222_3333_4444,
                descriptor_index: descriptor,
                action,
                phase: 1,
                ..ObjectStart::default()
            }
        }
        // Exact native phase predicate on the required-side query
        // path (task_owner.c): ENTRY/READY/RETURNING pass the range
        // check; a required query additionally demands READY.
        fn required_side_admits(side: &ObjectStart) -> bool {
            matches!(side.phase, 1..=3) && side.phase == 2
        }
        // (encapsulate, layout, template ptr, template count, arg 6,
        // stack cell, kem wired, output non-null, retained result,
        // return reads, return status)
        for (
            variant,
            (
                encapsulate,
                layout,
                template,
                count,
                arg6,
                stack_cell,
                kem_wired,
                output_non_null,
                retained,
                return_reads,
                return_status,
            ),
        ) in [
            // Healthy FULL calls retain the result cell.
            (
                true,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                true,
                0x7000u64,
                1u32,
                hst::VALUE,
            ),
            (
                true,
                LinuxLayout::Ilp32,
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                true,
                0x7000u64,
                1,
                hst::VALUE,
            ),
            (
                false,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(9u64),
                Ok(0x7000u64),
                true,
                true,
                0x7000u64,
                1,
                hst::VALUE,
            ),
            (
                false,
                LinuxLayout::Ilp32,
                Some(0x5000u64),
                Some(2u64),
                Some(9u64),
                Ok(0x7000u64),
                true,
                true,
                0x7000u64,
                1,
                hst::VALUE,
            ),
            // P0 finite refusals read nothing.
            (
                true,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                false,
                true,
                0u64,
                0,
                hst::UNREADABLE,
            ),
            (
                false,
                LinuxLayout::Ilp32,
                Some(0x5000u64),
                Some(2u64),
                Some(9u64),
                Ok(0x7000u64),
                false,
                true,
                0,
                0,
                hst::UNREADABLE,
            ),
            // Encapsulation query shapes keep the input only.
            (
                true,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                false,
                0,
                0,
                hst::UNREADABLE,
            ),
            (
                true,
                LinuxLayout::Ilp32,
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                false,
                0,
                0,
                hst::UNREADABLE,
            ),
            // Template-header overlap withholds output.
            (
                true,
                LinuxLayout::Lp64,
                Some(0x6FF0u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(0x7000u64),
                true,
                true,
                0,
                0,
                hst::UNREADABLE,
            ),
            // Length-cell overlap withholds output.
            (
                true,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(0x7004u64),
                Ok(0x7000u64),
                true,
                true,
                0,
                0,
                hst::UNREADABLE,
            ),
            // An unreadable arg-7 stack word retains nothing.
            (
                false,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(9u64),
                Err(()),
                true,
                true,
                0,
                0,
                hst::UNREADABLE,
            ),
            // An invalid result-cell span retains the pointer;
            // return marks INVALID_SPAN without reading.
            (
                true,
                LinuxLayout::Lp64,
                Some(0x5000u64),
                Some(2u64),
                Some(0x6000u64),
                Ok(u64::MAX),
                true,
                true,
                u64::MAX,
                0,
                hst::INVALID_SPAN,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let row = kem_row(encapsulate);
            let descriptor = kem_descriptor(encapsulate);
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, template),
                    (4, count),
                    (5, Some(0x8000)),
                    (6, arg6),
                    (7, None),
                    (0, None),
                ],
                stack_cell,
            );
            let mut side = native_entry_side(descriptor, row.action);
            assert!(
                spy.run(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    layout,
                    0x1000,
                    kem_wired,
                    output_non_null,
                    false,
                ),
                "variant {variant}"
            );
            // The production entry transaction advances ENTRY to
            // READY; the native binding survives the adapter.
            assert_eq!(side.phase, 2, "variant {variant}");
            assert!(required_side_admits(&side), "variant {variant}");
            assert_eq!(side.descriptor_index, descriptor, "variant {variant}");
            assert_eq!(side.action, row.action, "variant {variant}");
            assert_eq!(
                side.image.task_cookie, 0xC0FF_EE00_C0FF_EE00,
                "variant {variant}"
            );
            assert_eq!(
                side.image.exec_id, 0xE9EC_1D00_E9EC_1D00,
                "variant {variant}"
            );
            assert_eq!(side.entry_ns, 0x1111_2222_3333_4444, "variant {variant}");
            assert_eq!(side.result_ptrs, [retained, 0], "variant {variant}");
            // The same row flows into the production return: one
            // result read on the healthy path, zero on every
            // finite refusal, then RETURNING.
            let reads = core::cell::Cell::new(0u32);
            assert!(
                adapter_fill_return(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    0,
                    layout,
                    0,
                    0,
                    true,
                    crate::FnReader(|address, _layout| {
                        reads.set(reads.get() + 1);
                        assert_eq!(address, 0x7000, "variant {variant}");
                        Ok(0x777)
                    }),
                ),
                "variant {variant}"
            );
            assert_eq!(reads.get(), return_reads, "variant {variant}");
            assert_eq!(
                side.result_statuses,
                [return_status, hst::ABSENT],
                "variant {variant}"
            );
            assert_eq!(
                side.result_ptrs,
                [
                    if return_status == hst::VALUE {
                        0x777
                    } else {
                        0
                    },
                    0
                ],
                "variant {variant}"
            );
            assert_eq!(side.phase, 3, "variant {variant}");
        }
        // A wrapping arg-7 stack address refuses loudly: ENTRY is
        // kept for the caller's loud cleanup, never READY.
        let row = kem_row(true);
        let descriptor = kem_descriptor(true);
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = native_entry_side(descriptor, row.action);
        assert!(!spy.run(
            Some(&mut side),
            descriptor,
            Some(&row),
            LinuxLayout::Lp64,
            u64::MAX - 15,
            true,
            true,
            false,
        ));
        assert!(spy.reads.is_empty());
        assert_eq!(side.phase, 1);
        assert!(!required_side_admits(&side));
        // Other families pass through untouched: no phase store
        // leaks onto a row the generic fill owns.
        let mut other = kem_row(true);
        other.action = OBJECT_ACTION_DERIVE;
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = native_entry_side(descriptor, other.action);
        assert!(spy.run(
            Some(&mut side),
            descriptor,
            Some(&other),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            false,
        ));
        assert_eq!(side.phase, 1);
        assert_eq!(side.inputs, [0, 0]);
        assert_eq!(side.result_ptrs, [0, 0]);
        assert!(spy.fetches.is_empty());
        assert!(spy.reads.is_empty());
    }

    // Mutation caught (M02): a retained result on a detectable
    // ciphertext/result alias, or on an unavailable ciphertext
    // bound. Equality, interior overlap, at-or-above-base geometry
    // with unknown extent, unreadable arg 5 and a null
    // contradicting the non-null S1 verdict all withhold output;
    // only a result cell wholly below the known buffer base (or a
    // null decapsulation input, which has no span) retains. The
    // only target read in every leg is the arg-7 stack slot: no
    // ciphertext byte, length value, mechanism or template read.
    // The qualified input survives every output-only refusal.
    #[test]
    fn kem_entry_ciphertext_span_refusals_withhold_output() {
        use crate::object_capture::handle_status as hst;
        // Exact native ENTRY writes (task_owner.c): descriptor,
        // action, image pair, entry stamp, OBJECT_PHASE_ENTRY.
        fn native_entry_side(descriptor: u32, action: u8) -> ObjectStart {
            ObjectStart {
                image: ImageIdentity {
                    task_cookie: 0xC0FF_EE00_C0FF_EE00,
                    exec_id: 0xE9EC_1D00_E9EC_1D00,
                },
                entry_ns: 0x1111_2222_3333_4444,
                descriptor_index: descriptor,
                action,
                phase: 1,
                ..ObjectStart::default()
            }
        }
        // (encapsulate, layout, arg 5, stack cell, retain?)
        // Withhold legs first: variant 0 is the named RED
        // assertion pre-fix. Template header (0x5000, two slots)
        // and length cell (0x6000) stay disjoint in every leg, so
        // only the ciphertext guard fires.
        for (variant, (encapsulate, layout, arg5, stack_cell, retain)) in [
            // Equality: phKey == pCiphertext withholds.
            (true, LinuxLayout::Lp64, Some(0x7000u64), 0x7000u64, false),
            (false, LinuxLayout::Ilp32, Some(0x7000u64), 0x7000u64, false),
            // Interior overlap from below withholds.
            (true, LinuxLayout::Lp64, Some(0x7004u64), 0x7000u64, false),
            (false, LinuxLayout::Lp64, Some(0x7007u64), 0x7000u64, false),
            // At or above the base with unknown extent withholds.
            (true, LinuxLayout::Lp64, Some(0x6800u64), 0x7000u64, false),
            (false, LinuxLayout::Ilp32, Some(0x6800u64), 0x7000u64, false),
            // An unavailable ciphertext bound withholds.
            (true, LinuxLayout::Lp64, None, 0x7000u64, false),
            (false, LinuxLayout::Ilp32, None, 0x7000u64, false),
            // A null contradicting the non-null S1 verdict
            // withholds: the required bound is unavailable.
            (true, LinuxLayout::Lp64, Some(0u64), 0x7000u64, false),
            // Top-edge interior overlap withholds.
            (
                true,
                LinuxLayout::Lp64,
                Some(u64::MAX - 3),
                u64::MAX - 7,
                false,
            ),
            // Healthy disjoint input/output retains, both
            // functions and ABIs.
            (true, LinuxLayout::Lp64, Some(0x8000u64), 0x7000u64, true),
            (true, LinuxLayout::Ilp32, Some(0x8000u64), 0x7000u64, true),
            (false, LinuxLayout::Lp64, Some(0x8000u64), 0x7000u64, true),
            (false, LinuxLayout::Ilp32, Some(0x8000u64), 0x7000u64, true),
            // Touching the base is disjoint: the cell ends where
            // the buffer begins.
            (true, LinuxLayout::Lp64, Some(0x7008u64), 0x7000u64, true),
            (false, LinuxLayout::Ilp32, Some(0x7004u64), 0x7000u64, true),
            // Top-edge saturated overlap withholds: the cell's
            // inclusive last byte is the ciphertext's first byte,
            // and the overflowing exclusive end refuses.
            (true, LinuxLayout::Lp64, Some(u64::MAX), u64::MAX - 7, false),
            // Top-edge cell wholly below the base retains.
            (true, LinuxLayout::Lp64, Some(u64::MAX), u64::MAX - 8, true),
            // A null decapsulation input has no span: retains.
            (false, LinuxLayout::Lp64, Some(0u64), 0x7000u64, true),
        ]
        .into_iter()
        .enumerate()
        {
            let row = kem_row(encapsulate);
            let descriptor = kem_descriptor(encapsulate);
            let arg7 = if layout == LinuxLayout::Lp64 {
                0x1010u64
            } else {
                0x1020u64
            };
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, arg5),
                    (6, if encapsulate { Some(0x6000) } else { Some(9) }),
                    (7, None),
                    (0, None),
                ],
                Ok(stack_cell),
            );
            let mut side = native_entry_side(descriptor, row.action);
            assert!(
                spy.run(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    layout,
                    0x1000,
                    true,
                    true,
                    false,
                ),
                "variant {variant}"
            );
            // The ciphertext guard withholds the result pointer
            // while the qualified input and READY survive.
            assert_eq!(
                side.result_ptrs,
                if retain { [stack_cell, 0] } else { [0, 0] },
                "variant {variant}"
            );
            assert_eq!(side.phase, 2, "variant {variant}");
            assert_eq!(side.inputs, [0x1111, 0], "variant {variant}");
            assert_eq!(
                side.input_statuses,
                [hst::VALUE, hst::ABSENT],
                "variant {variant}"
            );
            // Approved guard evidence only: input, template
            // scalars, the encapsulation length-cell address, and
            // the ciphertext base. The arg-7 stack slot is the one
            // target read: no ciphertext, length-value, mechanism
            // or template read anywhere.
            assert_eq!(
                spy.fetches,
                if encapsulate {
                    alloc::vec![2, 3, 4, 6, 5]
                } else {
                    alloc::vec![2, 3, 4, 5]
                },
                "variant {variant}"
            );
            assert_eq!(spy.reads, alloc::vec![arg7], "variant {variant}");
            // The same row flows into the production return: one
            // result read on the disjoint path, zero on every
            // withheld path, then RETURNING.
            let reads = core::cell::Cell::new(0u32);
            assert!(
                adapter_fill_return(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    0,
                    layout,
                    0,
                    0,
                    true,
                    crate::FnReader(|address, _layout| {
                        reads.set(reads.get() + 1);
                        assert_eq!(address, stack_cell, "variant {variant}");
                        Ok(0x777)
                    }),
                ),
                "variant {variant}"
            );
            assert_eq!(reads.get(), u32::from(retain), "variant {variant}");
            assert_eq!(
                side.result_statuses,
                [
                    if retain { hst::VALUE } else { hst::UNREADABLE },
                    hst::ABSENT
                ],
                "variant {variant}"
            );
            assert_eq!(side.phase, 3, "variant {variant}");
        }
    }

    // The build flavor gates acquisition through the actual
    // KEM_CAPTURE_WIRED constant, never a literal: FULL builds
    // acquire exactly; P0 builds acquire nothing. Runs in both
    // configurations (the P0 cell runs this selector plus the
    // finite controls, never the FULL positives).
    #[test]
    fn kem_build_flavor_precedes_acquisition() {
        let p0 = cfg!(feature = "stub-object-attributes");
        assert_eq!(KEM_CAPTURE_WIRED, !p0, "flavor constant matches the build");
        for (encapsulate, layout) in [
            (true, LinuxLayout::Lp64),
            (true, LinuxLayout::Ilp32),
            (false, LinuxLayout::Lp64),
            (false, LinuxLayout::Ilp32),
        ] {
            let row = kem_row(encapsulate);
            let descriptor = kem_descriptor(encapsulate);
            let mut spy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, if encapsulate { Some(0x6000) } else { Some(9) }),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut side = ObjectStart {
                phase: 1,
                ..ObjectStart::default()
            };
            assert!(spy.run(
                Some(&mut side),
                descriptor,
                Some(&row),
                layout,
                0x1000,
                KEM_CAPTURE_WIRED,
                true,
                false,
            ));
            // Both flavors advance ENTRY to READY through the
            // production adapter; only FULL acquires.
            assert_eq!(side.phase, 2);
            if p0 {
                assert!(spy.fetches.is_empty(), "P0 fetches nothing");
                assert!(spy.reads.is_empty(), "P0 reads nothing");
                assert_eq!(side.inputs, [0, 0]);
                assert_eq!(side.result_ptrs, [0, 0]);
            } else {
                assert_eq!(
                    spy.fetches,
                    if encapsulate {
                        alloc::vec![2, 3, 4, 6, 5]
                    } else {
                        alloc::vec![2, 3, 4, 5]
                    }
                );
                assert_eq!(side.inputs, [0x1111, 0]);
                assert_eq!(side.result_ptrs, [0x7000, 0]);
            }
        }
    }

    // Duplicate, stale and lost KEM returns refuse with zero
    // reads: a consumed (RETURNING) row, an unadvanced (ENTRY)
    // row, a lost side, a mismatched descriptor and a foreign
    // phase never reach the result reader. No read precedes any
    // refusal.
    #[test]
    fn kem_return_duplicate_stale_and_custody_zero_reads() {
        use crate::object_capture::handle_status as hst;
        let row = kem_row(true);
        let descriptor = kem_descriptor(true);
        // The healthy route first: ENTRY -> READY -> one result
        // read -> RETURNING.
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = ObjectStart {
            phase: 1,
            ..ObjectStart::default()
        };
        assert!(spy.run(
            Some(&mut side),
            descriptor,
            Some(&row),
            LinuxLayout::Lp64,
            0x1000,
            true,
            true,
            false,
        ));
        assert_eq!(side.phase, 2);
        let reads = core::cell::Cell::new(0u32);
        let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
            reads.set(reads.get() + 1);
            assert_eq!(address, 0x7000);
            Ok(0x777)
        });
        assert!(adapter_fill_return(
            Some(&mut side),
            descriptor,
            Some(&row),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            true,
            read,
        ));
        assert_eq!(reads.get(), 1);
        assert_eq!(side.result_statuses, [hst::VALUE, hst::ABSENT]);
        assert_eq!(side.phase, 3);
        // A duplicate return on the consumed row refuses.
        let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
            reads.set(reads.get() + 1);
            assert_eq!(address, 0x7000);
            Ok(0x777)
        });
        assert!(!adapter_fill_return(
            Some(&mut side),
            descriptor,
            Some(&row),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            true,
            read,
        ));
        assert_eq!(reads.get(), 1, "duplicate return reads nothing");
        assert_eq!(side.phase, 3);
        // A stale return on an unadvanced ENTRY row refuses: the
        // row never reached READY (finding 1's pre-fix state).
        let mut stale = ObjectStart {
            phase: 1,
            ..ObjectStart::default()
        };
        stale.result_ptrs = [0x7000, 0];
        let read = crate::FnReader(|address: u64, _layout: LinuxLayout| {
            reads.set(reads.get() + 1);
            assert_eq!(address, 0x7000);
            Ok(0x777)
        });
        assert!(!adapter_fill_return(
            Some(&mut stale),
            descriptor,
            Some(&row),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            true,
            read,
        ));
        assert_eq!(reads.get(), 1, "stale return reads nothing");
        // A lost side refuses.
        let read = crate::FnReader(|_: u64, _layout: LinuxLayout| {
            reads.set(reads.get() + 1);
            Ok(0x777)
        });
        assert!(!adapter_fill_return(
            None,
            descriptor,
            Some(&row),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            true,
            read,
        ));
        assert_eq!(reads.get(), 1, "lost side reads nothing");
        // A mismatched descriptor refuses without reading.
        let mut side = ObjectStart {
            phase: 2,
            ..ObjectStart::default()
        };
        side.result_ptrs = [0x7000, 0];
        let read = crate::FnReader(|_: u64, _layout: LinuxLayout| {
            reads.set(reads.get() + 1);
            Ok(0x777)
        });
        assert!(!adapter_fill_return(
            Some(&mut side),
            descriptor,
            Some(&kem_row(false)),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            true,
            read,
        ));
        assert_eq!(reads.get(), 1, "custody mismatch reads nothing");
        // A foreign phase refuses without reading.
        let mut side = ObjectStart {
            phase: 9,
            ..ObjectStart::default()
        };
        side.result_ptrs = [0x7000, 0];
        let read = crate::FnReader(|_: u64, _layout: LinuxLayout| {
            reads.set(reads.get() + 1);
            Ok(0x777)
        });
        assert!(!adapter_fill_return(
            Some(&mut side),
            descriptor,
            Some(&row),
            0,
            LinuxLayout::Lp64,
            0,
            0,
            true,
            read,
        ));
        assert_eq!(reads.get(), 1, "foreign phase reads nothing");
        // An unjoined return on a live READY row refuses before any
        // read: loss of continuity never advances the row. Both
        // families; the S1 verdict is irrelevant to the gate.
        for encapsulate in [true, false] {
            let lrow = kem_row(encapsulate);
            let ldescriptor = kem_descriptor(encapsulate);
            let mut lspy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut lside = ObjectStart {
                phase: 1,
                ..ObjectStart::default()
            };
            assert!(lspy.run(
                Some(&mut lside),
                ldescriptor,
                Some(&lrow),
                LinuxLayout::Lp64,
                0x1000,
                true,
                true,
                false,
            ));
            assert_eq!(lside.phase, 2);
            let lreads = core::cell::Cell::new(0u32);
            assert!(!adapter_fill_return(
                Some(&mut lside),
                ldescriptor,
                Some(&lrow),
                0,
                LinuxLayout::Lp64,
                0,
                0,
                false,
                crate::FnReader(|_: u64, _layout: LinuxLayout| {
                    lreads.set(lreads.get() + 1);
                    Ok(0x777)
                }),
            ));
            assert_eq!(lreads.get(), 0, "unjoined loss reads nothing");
            assert_eq!(lside.phase, 2, "unjoined loss advances nothing");
        }
        // Full-width boundary twins: the return read preserves full
        // words exactly (no truncation, no masking); over-wide words
        // on Ilp32 mark INVALID_SPAN with a zero word. The read itself
        // is attempted once in every leg.
        for (encapsulate, layout, word, status) in [
            (
                true,
                LinuxLayout::Lp64,
                0xFFFF_FFFF_FFFF_FFFFu64,
                hst::VALUE,
            ),
            (
                true,
                LinuxLayout::Lp64,
                0x8000_0000_0000_0000u64,
                hst::VALUE,
            ),
            (
                false,
                LinuxLayout::Lp64,
                0xFFFF_FFFF_FFFF_FFFFu64,
                hst::VALUE,
            ),
            (
                false,
                LinuxLayout::Lp64,
                0x8000_0000_0000_0000u64,
                hst::VALUE,
            ),
            (true, LinuxLayout::Ilp32, 0xFFFF_FFFFu64, hst::VALUE),
            (
                true,
                LinuxLayout::Ilp32,
                0x1_0000_0000u64,
                hst::INVALID_SPAN,
            ),
            (false, LinuxLayout::Ilp32, 0xFFFF_FFFFu64, hst::VALUE),
            (
                false,
                LinuxLayout::Ilp32,
                0x1_0000_0000u64,
                hst::INVALID_SPAN,
            ),
        ] {
            let brow = kem_row(encapsulate);
            let bdescriptor = kem_descriptor(encapsulate);
            let mut bspy = KemSpy::new(
                [
                    (2, Some(0x1111)),
                    (3, Some(0x5000)),
                    (4, Some(2)),
                    (5, Some(0x8000)),
                    (6, Some(0x6000)),
                    (7, None),
                    (0, None),
                ],
                Ok(0x7000),
            );
            let mut bside = ObjectStart {
                phase: 1,
                ..ObjectStart::default()
            };
            assert!(bspy.run(
                Some(&mut bside),
                bdescriptor,
                Some(&brow),
                layout,
                0x1000,
                true,
                true,
                false,
            ));
            assert_eq!(bside.phase, 2);
            let breads = core::cell::Cell::new(0u32);
            assert!(adapter_fill_return(
                Some(&mut bside),
                bdescriptor,
                Some(&brow),
                0,
                layout,
                0,
                0,
                true,
                crate::FnReader(|address: u64, _layout: LinuxLayout| {
                    breads.set(breads.get() + 1);
                    assert_eq!(address, 0x7000);
                    Ok(word)
                }),
            ));
            assert_eq!(breads.get(), 1, "boundary word read once");
            assert_eq!(
                bside.result_statuses,
                [status, hst::ABSENT],
                "boundary status"
            );
            assert_eq!(
                bside.result_ptrs,
                [if status == hst::VALUE { word } else { 0 }, 0],
                "boundary word preserved or zeroed"
            );
            assert_eq!(bside.phase, 3);
        }
    }

    /// Emission-tail custody gate: malformed custody refuses without
    /// touching the tail; field values pass through verbatim for
    /// downstream validation. Both KEM families; the tail carries no
    /// find/requested sections for KEM rows.
    #[test]
    fn kem_tail_fill_refuses_malformed_custody() {
        use crate::object_capture::handle_status as hst;
        use crate::object_wire::ObjectCallWire;
        for encapsulate in [true, false] {
            let row = kem_row(encapsulate);
            let descriptor = kem_descriptor(encapsulate);
            let mut side = ObjectStart {
                phase: 3,
                descriptor_index: descriptor,
                layout: crate::object_wire::OBJECT_LAYOUT_LP64,
                action: row.action,
                inputs: [0x1111, 0],
                input_statuses: [hst::VALUE, hst::ABSENT],
                result_ptrs: [0x42, 0],
                result_statuses: [hst::VALUE, hst::ABSENT],
                ..ObjectStart::default()
            };
            // Healthy RETURNING side fills: header, handles and
            // statuses carried verbatim; KEM sections stay zero.
            let mut tail = ObjectCallWire::default();
            assert!(unsafe {
                adapter_tail_fill(&mut tail as *mut _, Some(&side), descriptor, Some(&row))
            });
            assert_eq!((tail.version, tail.bytes), (1, 240));
            assert_eq!(tail.descriptor_index, descriptor);
            assert_eq!(tail.action, row.action);
            assert_eq!(tail.input_handles, [0x1111, 0]);
            assert_eq!(tail.input_status, [hst::VALUE, hst::ABSENT]);
            assert_eq!(tail.result_handles, [0x42, 0]);
            assert_eq!(tail.result_status, [hst::VALUE, hst::ABSENT]);
            assert_eq!(tail.find_handles, [0; 8]);
            assert_eq!(tail.find_len, 0);
            // Malformed custody refuses; the tail stays untouched.
            for phase in [1u8, 2, 9] {
                side.phase = phase;
                let mut refused = ObjectCallWire::default();
                assert!(!unsafe {
                    adapter_tail_fill(&mut refused as *mut _, Some(&side), descriptor, Some(&row))
                });
                assert_eq!(refused.version, 0, "phase {phase} writes nothing");
            }
            side.phase = 3;
            let mut refused = ObjectCallWire::default();
            assert!(!unsafe {
                adapter_tail_fill(&mut refused as *mut _, None, descriptor, Some(&row))
            });
            assert_eq!(refused.version, 0, "lost side writes nothing");
            assert!(!unsafe {
                adapter_tail_fill(core::ptr::null_mut(), Some(&side), descriptor, Some(&row))
            });
            let mut refused = ObjectCallWire::default();
            assert!(!unsafe {
                adapter_tail_fill(
                    &mut refused as *mut _,
                    Some(&side),
                    descriptor + 1,
                    Some(&row),
                )
            });
            assert_eq!(refused.version, 0, "descriptor mismatch writes nothing");
            let mut refused = ObjectCallWire::default();
            assert!(!unsafe {
                adapter_tail_fill(&mut refused as *mut _, Some(&side), descriptor, None)
            });
            assert_eq!(refused.version, 0, "missing row writes nothing");
            let mut refused = ObjectCallWire::default();
            assert!(!unsafe {
                adapter_tail_fill(
                    &mut refused as *mut _,
                    Some(&side),
                    descriptor,
                    Some(&kem_row(!encapsulate)),
                )
            });
            assert_eq!(refused.version, 0, "sibling-family row writes nothing");
        }
    }

    /// P0-only ship vehicle: the default build wires FULL object
    /// attribute capture. Only the `stub-object-attributes` BPF build
    /// shuts the gate; its qualification is the P0 artifact contract
    /// plus the live 1M-kernel load, never this host suite. Gated
    /// out of P0 builds so the feature-selected cell compiles and
    /// runs its actual-constant and finite controls.
    #[test]
    #[cfg(not(feature = "stub-object-attributes"))]
    fn default_build_wires_attribute_capture() {
        const {
            assert!(
                ATTRIBUTE_CAPTURE_WIRED,
                "default build must wire FULL attribute capture"
            );
            assert!(
                !cfg!(feature = "stub-object-attributes"),
                "host tests never run stubbed"
            );
        }
    }

    fn recorded_stamp() -> crate::InstanceStamp {
        crate::InstanceStamp {
            epoch: 7,
            global: 3,
            fault: 1,
            file_slot_plus1: 5,
            flags: instance::STAMP_VALID,
        }
    }

    fn continuity_of(entry: crate::InstanceStamp, ret: crate::InstanceStamp) -> InstanceContinuity {
        InstanceContinuity {
            entry_ip: 0x1000,
            entry_stamp: entry,
            return_stamp: ret,
        }
    }

    /// Healthy twin: a joined call never bumps; a genuine straddle
    /// (recorded entry, moved return) and an unrecorded entry on an
    /// ACTIVE system (per-call failure: exec race, LRU eviction) always
    /// bump, on every coverage state.
    #[test]
    fn joined_and_straddle_join_refusal_accounting() {
        let recorded = recorded_stamp();
        let moved = crate::InstanceStamp {
            epoch: 8,
            ..recorded
        };
        let blank = crate::InstanceStamp::default();
        assert!(instance::stamp_joinable(recorded, recorded));
        assert!(!instance::stamp_joinable(recorded, moved));
        for coverage in [
            instance::COVERAGE_DISABLED,
            instance::COVERAGE_ENABLED,
            instance::COVERAGE_FAILED,
            u64::MAX,
        ] {
            assert!(
                !join_refusal_bump(&continuity_of(recorded, recorded), coverage),
                "joined call is silent on coverage {coverage}"
            );
            assert!(
                join_refusal_bump(&continuity_of(recorded, moved), coverage),
                "genuine straddle bumps on coverage {coverage}"
            );
        }
        assert!(
            join_refusal_bump(&continuity_of(blank, recorded), instance::COVERAGE_ENABLED),
            "unrecorded entry on an active system bumps"
        );
    }

    /// Failure twin: an unrecorded entry with coverage never-active
    /// (LTO-unverifiable kernels: every vng guest) stays silent, while a
    /// mid-run failure and an unreadable cell stay fail-closed (bump).
    #[test]
    fn never_active_coverage_silences_unstamped_join_refusal() {
        let recorded = recorded_stamp();
        let blank = crate::InstanceStamp::default();
        assert!(
            !join_refusal_bump(&continuity_of(blank, recorded), instance::COVERAGE_DISABLED),
            "unstamped refusal with never-active coverage stays silent"
        );
        assert!(
            join_refusal_bump(&continuity_of(blank, recorded), instance::COVERAGE_FAILED),
            "unstamped refusal after a mid-run failure bumps"
        );
        assert!(
            join_refusal_bump(&continuity_of(blank, recorded), u64::MAX),
            "unstamped refusal with an unreadable cell bumps"
        );
    }

    /// Healthy twin (trace-cgroup): a refused join on a RETIRED start is
    /// a matched return with withheld object detail, never a return
    /// without a recorded start. With a counting predicate it reports a
    /// semantic capture failure; with a silent predicate (never-active
    /// continuity) it reports nothing. Neither bumps unmatched.
    #[test]
    fn retired_refused_join_reports_semantic_or_silent_never_unmatched() {
        use super::{refused_join_accounting, RefusedBaseOutcome};
        for outcome in [
            RefusedBaseOutcome::Emitted,
            RefusedBaseOutcome::OutputFailed,
        ] {
            assert_eq!(
                refused_join_accounting(outcome, true),
                (false, true),
                "retired+counting reports semantic, not unmatched: {outcome:?}"
            );
            assert_eq!(
                refused_join_accounting(outcome, false),
                (false, false),
                "retired+silent stays silent: {outcome:?}"
            );
        }
    }

    /// Failure twin (trace-cgroup): a failed START retirement is genuinely
    /// a return without a recorded start and always bumps unmatched, on
    /// every predicate. Ring loss stays OutputFailed-only in the caller.
    #[test]
    fn failed_retirement_always_reports_unmatched() {
        use super::{refused_join_accounting, RefusedBaseOutcome};
        for predicate in [false, true] {
            assert_eq!(
                refused_join_accounting(RefusedBaseOutcome::RetirementFailed, predicate),
                (true, false),
                "failed retirement bumps unmatched on predicate {predicate}"
            );
        }
    }

    // ------------------------------------------------------------------
    // Length-evidence adapters (v0.8.0 keymeta Task 2, spec §5.1/§8.2).
    // ------------------------------------------------------------------

    use crate::evidence_table::{LENGTH_CAPACITY_MAX, LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR};
    use crate::object_capture::{CKR_BUFFER_TOO_SMALL, CKR_OK, CKR_PENDING};
    use crate::object_wire::{OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64};

    /// Scripted entry-argument table plus fetch/read spies for the length
    /// adapters. `word` scripts the single target-word read each phase
    /// performs at most (entry capacity, return value); `reads` logs every
    /// read address in order, `fetches` every argument fetch.
    struct LengthSpy {
        args: [(u8, Option<u64>); 7],
        fetches: Vec<u8>,
        reads: Vec<u64>,
        word: Result<u64, ()>,
    }

    impl LengthSpy {
        fn new(args: [(u8, Option<u64>); 7], word: Result<u64, ()>) -> Self {
            Self {
                args,
                fetches: Vec::new(),
                reads: Vec::new(),
                word,
            }
        }

        fn run_entry(
            &mut self,
            out: &mut EvidenceStart,
            descriptor: u32,
            layout: LinuxLayout,
            start_ts_ns: u64,
        ) -> bool {
            let args = &self.args;
            let word = self.word;
            let fetches = &mut self.fetches;
            let reads = &mut self.reads;
            let mut fetch = |index: u8| {
                fetches.push(index);
                args.iter()
                    .find(|(slot, _)| *slot == index)
                    .and_then(|(_, value)| *value)
            };
            let reader = crate::FnReader(|address: u64, _layout: LinuxLayout| {
                reads.push(address);
                word
            });
            adapter_length_entry(out, descriptor, layout, start_ts_ns, &mut fetch, reader)
        }

        fn run_return(
            &mut self,
            evidence: &EvidenceStart,
            start_ts_ns: Option<u64>,
            rv: u64,
            layout: LinuxLayout,
            joined: bool,
        ) -> LengthReturnVerdict {
            let reads = &mut self.reads;
            let word = self.word;
            let reader = crate::FnReader(|address: u64, _layout: LinuxLayout| {
                reads.push(address);
                word
            });
            adapter_length_return(evidence, start_ts_ns, rv, layout, joined, reader)
        }
    }

    fn length_args(pairs: &[(u8, Option<u64>)]) -> [(u8, Option<u64>); 7] {
        let mut args = [
            (0, None),
            (1, None),
            (2, None),
            (3, None),
            (4, None),
            (5, None),
            (6, None),
        ];
        for (index, value) in pairs {
            args[*index as usize] = (*index, *value);
        }
        args
    }

    fn length_function_ordinal(name: &str) -> u32 {
        (0..crate::MAX_DESCRIPTORS)
            .find(|index| pkcs11_module::function_name(*index as usize) == Some(name))
            .expect("the frozen catalog contains the length function")
    }

    fn length_descriptor(name: &str) -> u32 {
        length_function_ordinal(name) + 1
    }

    fn layout_code(layout: LinuxLayout) -> u8 {
        match layout {
            LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
            LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
        }
    }

    /// Whole-row zero assertion without `Debug` (stash rows hold target
    /// words and deliberately lack it, like the other stash rows):
    /// fieldwise equality with the default row.
    fn assert_evidence_zeroed(out: &EvidenceStart, context: &str) {
        assert_eq!(out.ev_cell, 0, "{context}: cell");
        assert_eq!(out.ev_ts_ns, 0, "{context}: stamp");
        assert_eq!(out.ev_kind, 0, "{context}: kind");
        assert_eq!(out.ev_layout, 0, "{context}: layout");
        assert_eq!(out.ev_flags, 0, "{context}: flags");
        assert_eq!(out.reserved, [0; 12], "{context}: reserved");
    }

    /// Every S-shape (LP64 + ia32): a disjoint cell with an admitted
    /// capacity retains (one capacity read at the cell), stamping the
    /// cell pointer, the START timestamp and the S kind. The heap-buffer/
    /// stack-word layout (cell above the buffer, the NSS and
    /// pkcs11-provider shape) is the accepted control.
    #[test]
    fn length_entry_accepts_s_cell_shapes() {
        let shapes = [
            ("C_Sign", 4, 3),
            ("C_SignRecover", 4, 3),
            ("C_SignFinal", 2, 1),
            ("C_Encrypt", 4, 3),
            ("C_WrapKey", 5, 4),
            ("C_EncapsulateKey", 6, 5),
        ];
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (name, cell_arg, base_arg) in shapes {
                let cell = 0x20_0000u64;
                let base = 0x10_0000u64;
                let capacity = 256u64;
                let mut spy = LengthSpy::new(
                    length_args(&[(cell_arg, Some(cell)), (base_arg, Some(base))]),
                    Ok(capacity),
                );
                let mut out = EvidenceStart::default();
                assert!(
                    spy.run_entry(&mut out, length_descriptor(name), layout, 0x3030,),
                    "{name} {layout:?}: disjoint cell retains"
                );
                assert_eq!(out.ev_cell, cell, "{name} {layout:?}: retained cell");
                assert_eq!(out.ev_ts_ns, 0x3030, "{name} {layout:?}: START stamp");
                assert_eq!(out.ev_kind, LENGTH_KIND_SCELL, "{name} {layout:?}: S kind");
                assert_eq!(
                    out.ev_layout,
                    layout_code(layout),
                    "{name} {layout:?}: layout"
                );
                assert_eq!(
                    spy.reads.as_slice(),
                    &[cell],
                    "{name} {layout:?}: one capacity read"
                );
                // The below-buffer layout is equally disjoint and retains.
                let mut spy = LengthSpy::new(
                    length_args(&[(cell_arg, Some(base - 0x1000)), (base_arg, Some(base))]),
                    Ok(capacity),
                );
                let mut out = EvidenceStart::default();
                assert!(
                    spy.run_entry(&mut out, length_descriptor(name), layout, 0x3030),
                    "{name} {layout:?}: below-buffer cell retains"
                );
            }
        }
    }

    /// Every V-shape (LP64 + ia32): the scalar snapshots with no
    /// dereference and no read, stamping the snapshot and the V kind.
    #[test]
    fn length_entry_accepts_v_scalar_shapes() {
        let shapes = [
            ("C_Verify", 4, 256u64),
            ("C_VerifyFinal", 2, 64u64),
            ("C_Decrypt", 2, 256u64),
            ("C_UnwrapKey", 4, 296u64),
            ("C_DecapsulateKey", 6, 1088u64),
        ];
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (name, scalar_arg, scalar) in shapes {
                let mut spy = LengthSpy::new(length_args(&[(scalar_arg, Some(scalar))]), Err(()));
                let mut out = EvidenceStart::default();
                assert!(
                    spy.run_entry(&mut out, length_descriptor(name), layout, 0x4040,),
                    "{name} {layout:?}: scalar snapshots"
                );
                assert_eq!(out.ev_cell, scalar, "{name} {layout:?}: snapshot held");
                assert_eq!(out.ev_ts_ns, 0x4040, "{name} {layout:?}: START stamp");
                assert_eq!(
                    out.ev_kind, LENGTH_KIND_VSCALAR,
                    "{name} {layout:?}: V kind"
                );
                assert_eq!(
                    out.ev_layout,
                    layout_code(layout),
                    "{name} {layout:?}: layout"
                );
                assert!(
                    spy.reads.is_empty(),
                    "{name} {layout:?}: V snapshots read nothing"
                );
            }
        }
    }

    /// Length relay, end to end on the pure seam: a relay outer
    /// (`C_VerifySignature`, `C_VerifySignatureFinal`) opens a pending
    /// row with no fetch and no read; the suppressed nested inner's
    /// own V-snapshot (`C_Verify` arg 4, `C_VerifyFinal` arg 2) fills
    /// it once; the outer's return resolves the relayed value on
    /// CKR_OK through the ordinary return adapter. A pending row
    /// stays base-form and resolves unavailable if ever adapted.
    #[test]
    fn length_relay_opens_fills_once_and_resolves() {
        let pairs = [
            ("C_VerifySignature", "C_Verify", 4u8),
            ("C_VerifySignatureFinal", "C_VerifyFinal", 2u8),
        ];
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (outer, inner, scalar_arg) in pairs {
                let context = alloc::format!("{outer}<-{inner} {layout:?}");
                let mut row = EvidenceStart::default();
                assert!(
                    relay_pending_row(&mut row, length_descriptor(outer), layout, 0x5150),
                    "{context}: pending row opens"
                );
                assert_eq!(row.ev_cell, 0, "{context}: no value yet");
                assert_eq!(row.ev_kind, 0, "{context}: no kind yet");
                assert_eq!(row.ev_ts_ns, 0x5150, "{context}: START stamp");
                assert_eq!(row.ev_layout, layout_code(layout), "{context}: layout");
                assert_eq!(row.ev_flags, EV_FLAG_RELAY_PENDING, "{context}: pending");
                assert_eq!(row.reserved, [0; 12], "{context}: reserved");
                assert!(!relay_row_relayed(&row), "{context}: pending is base form");
                assert_eq!(
                    adapter_length_return(
                        &row,
                        Some(0x5150),
                        CKR_OK,
                        layout,
                        true,
                        crate::FnReader(|_: u64, _: LinuxLayout| -> Result<u64, ()> {
                            panic!("no read")
                        })
                    ),
                    LengthReturnVerdict::Unavailable,
                    "{context}: a pending row never yields a value"
                );
                // The inner's own entry evidence, bound to the
                // outer's stamp (the relay passes the row's stamp).
                let mut spy = LengthSpy::new(length_args(&[(scalar_arg, Some(256))]), Err(()));
                let mut first = EvidenceStart::default();
                assert!(spy.run_entry(&mut first, length_descriptor(inner), layout, row.ev_ts_ns));
                assert!(relay_fill(&mut row, &first), "{context}: first inner fills");
                assert!(relay_row_relayed(&row), "{context}: relayed is length form");
                assert_eq!(row.ev_cell, 256, "{context}: relayed value");
                assert_eq!(row.ev_kind, LENGTH_KIND_VSCALAR, "{context}: V kind");
                assert_eq!(row.ev_flags, EV_FLAG_RELAYED, "{context}: relayed");
                // First inner wins: a second nested inner never
                // overwrites the relayed value.
                let mut second = first;
                second.ev_cell = 512;
                assert!(
                    !relay_fill(&mut row, &second),
                    "{context}: second inner refused"
                );
                assert_eq!(row.ev_cell, 256, "{context}: first value kept");
                assert!(spy.reads.is_empty(), "{context}: no target read");
                let mut reader_spy = LengthSpy::new(length_args(&[]), Err(()));
                assert_eq!(
                    reader_spy.run_return(&row, Some(0x5150), CKR_OK, layout, true),
                    LengthReturnVerdict::Value(256),
                    "{context}: OK return resolves the relayed value"
                );
                assert_eq!(
                    reader_spy.run_return(
                        &row,
                        Some(0x5150),
                        crate::object_flow::CKR_SIGNATURE_INVALID,
                        layout,
                        true
                    ),
                    LengthReturnVerdict::Unavailable,
                    "{context}: a failed verify carries no length"
                );
                assert_eq!(
                    reader_spy.run_return(&row, Some(0x5151), CKR_OK, layout, true),
                    LengthReturnVerdict::StashMismatch,
                    "{context}: another START's stamp mismatches"
                );
                assert!(
                    reader_spy.reads.is_empty(),
                    "{context}: V resolves without reads"
                );
            }
        }
    }

    /// Relay refusals, one per guard: only relay outers open a pending
    /// row; only a pending, kindless row takes a fill; only an
    /// ordinary V-snapshot with the row's layout and stamp fills it.
    #[test]
    fn length_relay_refuses_every_other_shape() {
        let layout = LinuxLayout::Lp64;
        for name in [
            "C_Verify",
            "C_VerifyFinal",
            "C_Sign",
            "C_VerifySignatureInit",
            "C_VerifySignatureUpdate",
            "C_VerifyRecover",
            "C_VerifyMessage",
            "C_Initialize",
        ] {
            let mut row = EvidenceStart {
                ev_cell: 7,
                ..EvidenceStart::default()
            };
            assert!(
                !relay_pending_row(&mut row, length_descriptor(name), layout, 1),
                "{name}: not a relay outer"
            );
            assert_evidence_zeroed(&row, name);
        }
        for descriptor in [0, crate::MAX_DESCRIPTORS, u32::MAX] {
            let mut row = EvidenceStart::default();
            assert!(!relay_pending_row(&mut row, descriptor, layout, 1));
            assert_evidence_zeroed(&row, "out of range");
        }
        let mut pending = EvidenceStart::default();
        assert!(relay_pending_row(
            &mut pending,
            length_descriptor("C_VerifySignature"),
            layout,
            0x77
        ));
        let inner = EvidenceStart {
            ev_cell: 256,
            ev_ts_ns: 0x77,
            ev_kind: LENGTH_KIND_VSCALAR,
            ev_layout: OBJECT_LAYOUT_LP64,
            ev_flags: 0,
            reserved: [0; 12],
        };
        // Row-side guards: an ordinary endpoint's row (flags 0), a
        // relayed row, and a pending row that somehow holds a kind.
        let ordinary = EvidenceStart {
            ev_flags: 0,
            ..pending
        };
        let relayed = EvidenceStart {
            ev_flags: EV_FLAG_RELAYED,
            ev_kind: LENGTH_KIND_VSCALAR,
            ev_cell: 64,
            ..pending
        };
        let kinded = EvidenceStart {
            ev_kind: LENGTH_KIND_SCELL,
            ..pending
        };
        for (name, row) in [
            ("ordinary", ordinary),
            ("relayed", relayed),
            ("kinded", kinded),
        ] {
            let mut target = row;
            assert!(
                !relay_fill(&mut target, &inner),
                "{name} row refuses a fill"
            );
            assert!(target == row, "{name} row unchanged");
        }
        // Inner-side guards.
        for (name, bad) in [
            (
                "S-cell inner",
                EvidenceStart {
                    ev_kind: LENGTH_KIND_SCELL,
                    ..inner
                },
            ),
            (
                "kindless inner",
                EvidenceStart {
                    ev_kind: 0,
                    ..inner
                },
            ),
            (
                "flagged inner",
                EvidenceStart {
                    ev_flags: EV_FLAG_RELAYED,
                    ..inner
                },
            ),
            (
                "other layout",
                EvidenceStart {
                    ev_layout: OBJECT_LAYOUT_ILP32,
                    ..inner
                },
            ),
            (
                "other stamp",
                EvidenceStart {
                    ev_ts_ns: 0x78,
                    ..inner
                },
            ),
        ] {
            let mut target = pending;
            assert!(!relay_fill(&mut target, &bad), "{name} refused");
            assert!(target == pending, "{name}: row unchanged");
        }
        let mut target = pending;
        assert!(relay_fill(&mut target, &inner), "the control fills");
        // Only a relayed V row takes the length form.
        for (name, row, want) in [
            ("pending", pending, false),
            ("ordinary", ordinary, false),
            ("kinded", kinded, false),
            ("relayed", target, true),
            (
                "relayed flag, S kind",
                EvidenceStart {
                    ev_kind: LENGTH_KIND_SCELL,
                    ..target
                },
                false,
            ),
        ] {
            assert_eq!(relay_row_relayed(&row), want, "{name}");
        }
    }

    /// An unreadable V-scalar fetch retains nothing with zero reads.
    #[test]
    fn length_entry_refuses_unreadable_scalar_fetch() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let mut spy = LengthSpy::new(length_args(&[]), Err(()));
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Verify"), layout, 1),
                "{layout:?}: unreadable scalar refuses"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            assert!(spy.reads.is_empty(), "{layout:?}: zero reads");
        }
    }

    /// Null and unreadable cells retain nothing with zero reads; the
    /// refused shape retains zero (`length_query_no_cell`).
    #[test]
    fn length_entry_refuses_null_and_unreadable_cells() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for cell in [None, Some(0)] {
                let mut spy =
                    LengthSpy::new(length_args(&[(4, cell), (3, Some(0x10_0000))]), Ok(256));
                let mut out = EvidenceStart::default();
                assert!(
                    !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                    "{layout:?} cell {cell:?}: no retention"
                );
                assert_evidence_zeroed(&out, "refused retains zero");
                assert!(spy.reads.is_empty(), "{layout:?}: null cell reads nothing");
            }
            // An unreadable capacity word refuses the same way.
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
                Err(()),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                "{layout:?}: unreadable capacity refuses"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            assert_eq!(spy.reads.as_slice(), &[0x20_0000]);
        }
    }

    /// Absurd capacities (above 1 MiB, the anti-bulk bound) and faulting
    /// cell spans refuse with a named unavailable, never a guessed bound.
    #[test]
    fn length_entry_refuses_absurd_capacity_and_span_faults() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for capacity in [LENGTH_CAPACITY_MAX + 1, u64::from(u32::MAX) + 1, u64::MAX] {
                // ia32 words never exceed 32 bits from a real reader; the
                // hostile-width twin below pins the injected case, so skip
                // the unrepresentable capacities here.
                if layout == LinuxLayout::Ilp32 && capacity > u64::from(u32::MAX) {
                    continue;
                }
                let mut spy = LengthSpy::new(
                    length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
                    Ok(capacity),
                );
                let mut out = EvidenceStart::default();
                assert!(
                    !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                    "{layout:?} capacity {capacity}: absurd refuses"
                );
                assert_evidence_zeroed(&out, "refused retains zero");
            }
            // Far-cell geometry pins the 1 MiB bound itself: the cell
            // sits beyond base+capacity for an absurd capacity, so only
            // the bound refuses (disjointness and overflow guards pass).
            // Without the bound this shape would retain.
            let far_capacity = LENGTH_CAPACITY_MAX + 1;
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(0x40_0000)), (3, Some(0x10_0000))]),
                Ok(far_capacity),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                "{layout:?}: far-cell absurd capacity refuses by the bound"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            // Exactly 1 MiB is admitted (the bound is inclusive): the
            // span [base, base + 1MiB) ends exactly where the disjoint
            // cell starts, so this shape retains.
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
                Ok(LENGTH_CAPACITY_MAX),
            );
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                "{layout:?}: exactly 1 MiB is admitted"
            );
            assert_eq!(out.ev_cell, 0x20_0000);
            // A cell whose own word span faults refuses before any read.
            let cell = u64::MAX - 3;
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(cell)), (3, Some(0x10_0000))]),
                Ok(256),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                "{layout:?}: faulting cell span refuses"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            assert!(
                spy.reads.is_empty(),
                "{layout:?}: faulting span reads nothing"
            );
        }
    }

    /// Disjointness twins (§5.1): a cell on or inside
    /// `[base, base+C)` refuses, `base+C` overflow refuses, either-side
    /// disjointness retains. Overlap never guesses a bound.
    #[test]
    fn length_entry_disjointness_guards() {
        let word = LinuxLayout::Lp64.word_bytes() as u64;
        let base = 0x10_0000u64;
        let capacity = 256u64;
        // Inside, at the base, one byte inside the end, and straddling
        // the end by one byte: all overlap, all refuse.
        for cell in [
            base,
            base + 1,
            base + capacity - 1,
            base + capacity - word + 1,
        ] {
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(cell)), (3, Some(base))]),
                Ok(capacity),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
                "cell {cell:#x} overlaps and refuses"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            assert_eq!(
                spy.reads.as_slice(),
                &[cell],
                "overlap refuses after the capacity read"
            );
        }
        // Exactly adjacent on either side is disjoint and retains.
        for cell in [base - word, base + capacity] {
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(cell)), (3, Some(base))]),
                Ok(capacity),
            );
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
                "adjacent cell {cell:#x} retains"
            );
        }
        // `base + C` overflow refuses (never a saturating bound).
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(0x20_0000)), (3, Some(u64::MAX - 10))]),
            Ok(256),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
            "base+C overflow refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        // An unreadable base fetch refuses: disjointness against an
        // unknown base is unprovable (fail closed, unlike NULL).
        let mut spy = LengthSpy::new(length_args(&[(4, Some(0x20_0000))]), Ok(256));
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
            "unreadable base refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
    }

    /// Null-base rule (§5.1): a NULL base skips the disjointness check
    /// and the cell still reads — query shapes read at BPF (userspace
    /// drops the value, never classifies it). All six S-shapes,
    /// including encapsulate, where this diverges deliberately from the
    /// T0 null-ciphertext withhold (T0 needs the extent as a bound;
    /// the length cell needs only disjointness).
    #[test]
    fn length_entry_null_base_reads_query_shapes() {
        let shapes = [
            ("C_Sign", 4, 3),
            ("C_SignRecover", 4, 3),
            ("C_SignFinal", 2, 1),
            ("C_Encrypt", 4, 3),
            ("C_WrapKey", 5, 4),
            ("C_EncapsulateKey", 6, 5),
        ];
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (name, cell_arg, base_arg) in shapes {
                let cell = 0x20_0000u64;
                let mut spy = LengthSpy::new(
                    length_args(&[(cell_arg, Some(cell)), (base_arg, Some(0))]),
                    Ok(256),
                );
                let mut out = EvidenceStart::default();
                assert!(
                    spy.run_entry(&mut out, length_descriptor(name), layout, 1),
                    "{name} {layout:?}: NULL base reads (query shape)"
                );
                assert_eq!(out.ev_cell, cell);
                assert_eq!(spy.reads.as_slice(), &[cell]);
            }
        }
    }

    /// Hostile-width twins: ia32 words with high bits refuse (never a
    /// truncated snapshot), while LP64 words pass full-width and
    /// unmasked so userspace equality refuses OR-aliases (`1<<16` /
    /// `1<<32`) instead of the adapter guessing.
    #[test]
    fn length_entry_refuses_hostile_widths() {
        // ia32 V-scalar with high bits: refused, nothing retained.
        let mut spy = LengthSpy::new(length_args(&[(4, Some(256 | (1 << 32)))]), Err(()));
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(
                &mut out,
                length_descriptor("C_Verify"),
                LinuxLayout::Ilp32,
                1
            ),
            "ia32 high-bit scalar refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        assert!(spy.reads.is_empty());
        // ia32 S-cell capacity with high bits (injected reader): refused.
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
            Ok(256 | (1 << 32)),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Ilp32, 1),
            "ia32 high-bit capacity refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        // LP64 V-scalar passes full-width and unmasked: the OR-aliased
        // word is held exactly, and finite classification (userspace)
        // refuses it by equality — the adapter never truncates.
        for scalar in [256 | (1 << 16), 256 | (1 << 32)] {
            let mut spy = LengthSpy::new(length_args(&[(4, Some(scalar))]), Err(()));
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(
                    &mut out,
                    length_descriptor("C_Verify"),
                    LinuxLayout::Lp64,
                    1
                ),
                "LP64 scalar {scalar:#x} passes unmasked"
            );
            assert_eq!(out.ev_cell, scalar);
        }
        // LP64 S-cell capacity above the bound refuses even when the
        // low word alone names a classifiable length (no masking to
        // manufacture a small capacity).
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
            Ok(256 | (1 << 32)),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
            "LP64 OR-aliased capacity refuses by bound, never masked"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
    }

    /// Non-evidence descriptors (count-only zero, unlisted functions,
    /// info endpoints, out-of-range) retain nothing with zero reads.
    #[test]
    fn length_entry_rejects_non_evidence_descriptors() {
        use crate::MAX_DESCRIPTORS;
        let mut cases = vec![0, MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX];
        for name in [
            "C_Initialize",
            "C_SignInit",
            "C_GetInfo",
            "C_GetTokenInfo",
            "C_GetMechanismInfo",
        ] {
            cases.push(length_descriptor(name));
        }
        for descriptor in cases {
            for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
                let mut spy = LengthSpy::new(
                    length_args(&[
                        (2, Some(0x20_0000)),
                        (3, Some(0x10_0000)),
                        (4, Some(0x20_0000)),
                        (5, Some(0x10_0000)),
                        (6, Some(0x20_0000)),
                    ]),
                    Ok(256),
                );
                let mut out = EvidenceStart::default();
                assert!(
                    !spy.run_entry(&mut out, descriptor, layout, 1),
                    "descriptor {descriptor} {layout:?}: no retention"
                );
                assert_evidence_zeroed(&out, "refused retains zero");
                assert!(spy.reads.is_empty(), "descriptor {descriptor}: zero reads");
            }
        }
    }

    /// Fetch-seam twin (§5.1, §8.2): on the positive path the entry
    /// adapter fetches exactly the masked positions for all eleven
    /// rows on both ABIs — the S cell then its §5.1 base, or the V
    /// scalar alone — and on every refusal shape (count-only zero
    /// including the narrowed path, unlisted, info, out-of-range)
    /// it fetches nothing. The BPF stash prefetches through the
    /// same mask, so the spy sees the production fetch set: any
    /// extra acquisition fails here.
    #[test]
    fn length_entry_adapter_fetches_only_masked_positions() {
        use crate::evidence_table::length_entry_fetch_mask;
        use crate::MAX_DESCRIPTORS;
        let s_rows = [
            ("C_Sign", 4u8, 3u8),
            ("C_SignRecover", 4, 3),
            ("C_SignFinal", 2, 1),
            ("C_Encrypt", 4, 3),
            ("C_WrapKey", 5, 4),
            ("C_EncapsulateKey", 6, 5),
        ];
        let v_rows = [
            ("C_Verify", 4u8),
            ("C_VerifyFinal", 2),
            ("C_Decrypt", 2),
            ("C_UnwrapKey", 4),
            ("C_DecapsulateKey", 6),
        ];
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (name, cell_arg, base_arg) in s_rows {
                let cell = 0x20_0000u64;
                let base = 0x10_0000u64;
                let mut spy = LengthSpy::new(
                    length_args(&[(cell_arg, Some(cell)), (base_arg, Some(base))]),
                    Ok(256),
                );
                let mut out = EvidenceStart::default();
                let descriptor = length_descriptor(name);
                assert!(
                    spy.run_entry(&mut out, descriptor, layout, 0x3030),
                    "{name} {layout:?}: positive path retains"
                );
                assert_eq!(
                    spy.fetches.as_slice(),
                    &[cell_arg, base_arg],
                    "{name} {layout:?}: cell then base, nothing else"
                );
                let mask = length_entry_fetch_mask(descriptor);
                assert_eq!(
                    mask,
                    (1 << cell_arg) | (1 << base_arg),
                    "{name}: mask covers exactly the fetched words"
                );
            }
            for (name, scalar_arg) in v_rows {
                let mut spy = LengthSpy::new(length_args(&[(scalar_arg, Some(128))]), Ok(256));
                let mut out = EvidenceStart::default();
                let descriptor = length_descriptor(name);
                assert!(
                    spy.run_entry(&mut out, descriptor, layout, 0x3030),
                    "{name} {layout:?}: positive path retains"
                );
                assert_eq!(
                    spy.fetches.as_slice(),
                    &[scalar_arg],
                    "{name} {layout:?}: scalar alone, nothing else"
                );
                assert_eq!(
                    length_entry_fetch_mask(descriptor),
                    1 << scalar_arg,
                    "{name}: mask covers exactly the fetched word"
                );
            }
            // Refusal shapes fetch nothing on either ABI: the
            // narrowed path resolves descriptor 0, like count-only.
            let mut refused = vec![0, MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX];
            for name in [
                "C_Initialize",
                "C_SignInit",
                "C_GetInfo",
                "C_GetTokenInfo",
                "C_GetMechanismInfo",
            ] {
                refused.push(length_descriptor(name));
            }
            for descriptor in refused {
                let mut spy = LengthSpy::new(
                    length_args(&[
                        (1, Some(0x30_0000)),
                        (2, Some(0x20_0000)),
                        (3, Some(0x10_0000)),
                        (4, Some(0x20_0000)),
                        (5, Some(0x10_0000)),
                        (6, Some(0x20_0000)),
                    ]),
                    Ok(256),
                );
                let mut out = EvidenceStart::default();
                assert!(
                    !spy.run_entry(&mut out, descriptor, layout, 1),
                    "descriptor {descriptor} {layout:?}: no retention"
                );
                assert!(
                    spy.fetches.is_empty(),
                    "descriptor {descriptor} {layout:?}: zero fetches"
                );
                assert_eq!(
                    length_entry_fetch_mask(descriptor),
                    0,
                    "descriptor {descriptor}: mask refuses before any fetch"
                );
            }
        }
    }

    /// Production-boundary acquisition twin (§5.1, §8.2): the BPF
    /// stash acquires through the shared
    /// `acquire_length_entry_args!` macro, so this spy exercises the
    /// actual guarded fetch expression — no downstream seam stands
    /// between the spy and the reads. For every length row on both ABIs the
    /// fetch sequence is exactly the mask's indices in ascending
    /// order, every masked slot is populated with its own word, and
    /// the presence mask equals the entry-fetch mask. Every refusal
    /// shape resolves a zero mask and fetches nothing: the stash
    /// deletes any stale row and returns before the acquisition
    /// call. Each single-bit mask fetches exactly its own index,
    /// binding every guard to its literal; a failed fetch attempt is
    /// still observed while its slot stays zero and unset.
    #[test]
    fn length_entry_acquisition_fetches_exactly_masked_positions() {
        // No import for the macro: `macro_rules!` textual scope
        // already carries it past its definition in this crate.
        use crate::evidence_table::length_entry_fetch_mask;
        use crate::MAX_DESCRIPTORS;
        // Scripted acquisition run: the production macro with a spy
        // fetch, and index-tagged words, so a swapped slot fails
        // loudly instead of hiding behind a constant. `fail` scripts
        // one failed fetch attempt.
        let run = |layout: LinuxLayout, mask: u8, fail: Option<u8>| {
            let mut fetches = Vec::new();
            let mut fetch = |_: &(), index: u8, _: LinuxLayout| -> Result<u64, ()> {
                fetches.push(index);
                if fail == Some(index) {
                    return Err(());
                }
                Ok(0x1_0000 + u64::from(index))
            };
            let mut words = [0u64; 7];
            let mut present: u8 = 0;
            acquire_length_entry_args!(fetch, &(), layout, mask, words, present);
            (fetches, words, present)
        };
        let s_rows: [(&str, [u8; 2]); 6] = [
            ("C_Sign", [3, 4]),
            ("C_SignRecover", [3, 4]),
            ("C_SignFinal", [1, 2]),
            ("C_Encrypt", [3, 4]),
            ("C_WrapKey", [4, 5]),
            ("C_EncapsulateKey", [5, 6]),
        ];
        let v_rows: [(&str, u8); 5] = [
            ("C_Verify", 4),
            ("C_VerifyFinal", 2),
            ("C_Decrypt", 2),
            ("C_UnwrapKey", 4),
            ("C_DecapsulateKey", 6),
        ];
        // The Tier-2 RED controls name these descriptors exactly:
        // 31/C_Encrypt authorizes [3, 4] (an extra seventh-argument
        // fetch reads [3, 4, 6]); 35/C_Decrypt authorizes [2]
        // (swapped bits 1/2 read [1]). Asserted first so a
        // regression fails here with the exact specified signature.
        assert_eq!(length_descriptor("C_Encrypt"), 31);
        assert_eq!(length_descriptor("C_Decrypt"), 35);
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let (fetches, _, _) = run(layout, length_entry_fetch_mask(31), None);
            assert_eq!(
                fetches.as_slice(),
                &[3u8, 4],
                "descriptor 31 (C_Encrypt) {layout:?}"
            );
            let (fetches, _, _) = run(layout, length_entry_fetch_mask(35), None);
            assert_eq!(
                fetches.as_slice(),
                &[2u8],
                "descriptor 35 (C_Decrypt) {layout:?}"
            );
        }
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for (name, sequence) in s_rows {
                let descriptor = length_descriptor(name);
                let mask = length_entry_fetch_mask(descriptor);
                assert_eq!(
                    mask,
                    (1 << sequence[0]) | (1 << sequence[1]),
                    "{name}: mask covers exactly the fetched words"
                );
                let (fetches, words, present) = run(layout, mask, None);
                assert_eq!(
                    fetches.as_slice(),
                    &sequence,
                    "{name} {layout:?}: ascending mask order, nothing else"
                );
                assert_eq!(present, mask, "{name} {layout:?}: presence equals the mask");
                assert_eq!(words[0], 0, "{name} {layout:?}: index 0 never fetched");
                for index in 1..=6u8 {
                    let expected = if mask & (1 << index) != 0 {
                        0x1_0000 + u64::from(index)
                    } else {
                        0
                    };
                    assert_eq!(
                        words[index as usize], expected,
                        "{name} {layout:?}: slot {index}"
                    );
                }
            }
            for (name, scalar) in v_rows {
                let descriptor = length_descriptor(name);
                let mask = length_entry_fetch_mask(descriptor);
                assert_eq!(
                    mask,
                    1 << scalar,
                    "{name}: mask covers exactly the fetched word"
                );
                let (fetches, words, present) = run(layout, mask, None);
                assert_eq!(
                    fetches.as_slice(),
                    &[scalar],
                    "{name} {layout:?}: scalar alone, nothing else"
                );
                assert_eq!(present, mask, "{name} {layout:?}: presence equals the mask");
                assert_eq!(words[0], 0, "{name} {layout:?}: index 0 never fetched");
                for index in 1..=6u8 {
                    let expected = if index == scalar {
                        0x1_0000 + u64::from(index)
                    } else {
                        0
                    };
                    assert_eq!(
                        words[index as usize], expected,
                        "{name} {layout:?}: slot {index}"
                    );
                }
            }
            // Single-bit guard binding: each mask bit fetches exactly
            // its own index, binding every guard to its literal.
            for index in 1..=6u8 {
                let (fetches, words, present) = run(layout, 1 << index, None);
                assert_eq!(
                    fetches.as_slice(),
                    &[index],
                    "{layout:?}: bit {index} fetches index {index} alone"
                );
                assert_eq!(
                    present,
                    1 << index,
                    "{layout:?}: bit {index} sets only its presence bit"
                );
                assert_eq!(
                    words[index as usize],
                    0x1_0000 + u64::from(index),
                    "{layout:?}: bit {index} populates its slot"
                );
            }
            // A failed fetch attempt is still an observed
            // acquisition; its slot stays zero and unset.
            let (fetches, words, present) = run(layout, 0x18, Some(3));
            assert_eq!(
                fetches.as_slice(),
                &[3, 4],
                "{layout:?}: the failed attempt is still observed"
            );
            assert_eq!(present, 0x10, "{layout:?}: the failed slot stays unset");
            assert_eq!(words[3], 0, "{layout:?}: the failed slot stays zero");
            assert_eq!(
                words[4], 0x1_0004,
                "{layout:?}: the surviving slot keeps its word"
            );
            // Refusal shapes resolve a zero mask: the stash deletes
            // any stale row and returns before the acquisition call,
            // so the spy observes nothing. A zero mask handed to the
            // shared expression directly fetches nothing either.
            let mut refused = vec![0, MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX];
            for name in [
                "C_Initialize",
                "C_SignInit",
                "C_GetInfo",
                "C_GetTokenInfo",
                "C_GetMechanismInfo",
            ] {
                refused.push(length_descriptor(name));
            }
            for descriptor in refused {
                assert_eq!(
                    length_entry_fetch_mask(descriptor),
                    0,
                    "descriptor {descriptor}: mask refuses before any fetch"
                );
                let (fetches, words, present) = run(layout, 0, None);
                assert!(
                    fetches.is_empty(),
                    "descriptor {descriptor} {layout:?}: zero fetches"
                );
                assert_eq!(
                    present, 0,
                    "descriptor {descriptor} {layout:?}: zero presence"
                );
                assert_eq!(
                    words, [0u64; 7],
                    "descriptor {descriptor} {layout:?}: zero words"
                );
            }
        }
    }

    /// Terminal CKR_OK reads: S-cells read the word once at the
    /// retained cell (query shapes included — BPF cannot tell, so it
    /// reads and userspace drops the value); V-scalars resolve to the
    /// snapshot with zero reads.
    #[test]
    fn length_return_reads_terminal_ok() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let cell = 0x20_0000u64;
            let evidence = EvidenceStart {
                ev_cell: cell,
                ev_ts_ns: 0x3030,
                ev_kind: LENGTH_KIND_SCELL,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_OK, layout, true),
                LengthReturnVerdict::Value(256),
                "{layout:?}: S-cell OK reads"
            );
            assert_eq!(spy.reads.as_slice(), &[cell]);
            // A failed cell read at return is unavailable, never guessed.
            let mut spy = LengthSpy::new(length_args(&[]), Err(()));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_OK, layout, true),
                LengthReturnVerdict::Unavailable,
                "{layout:?}: unreadable cell is unavailable"
            );
            let snapshot = EvidenceStart {
                ev_cell: 256,
                ev_ts_ns: 0x3030,
                ev_kind: LENGTH_KIND_VSCALAR,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            let mut spy = LengthSpy::new(length_args(&[]), Err(()));
            assert_eq!(
                spy.run_return(&snapshot, Some(0x3030), CKR_OK, layout, true),
                LengthReturnVerdict::Value(256),
                "{layout:?}: V-scalar OK resolves the snapshot"
            );
            assert!(spy.reads.is_empty(), "{layout:?}: V return reads nothing");
        }
    }

    /// BUFFER_TOO_SMALL reads on S-cells only (the provider wrote the
    /// exact required length — kept as corroboration userspace-side,
    /// never as a completion); V-scalars admit CKR_OK alone.
    #[test]
    fn length_return_reads_buffer_too_small_on_cells_only() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let cell = 0x20_0000u64;
            let evidence = EvidenceStart {
                ev_cell: cell,
                ev_ts_ns: 0x3030,
                ev_kind: LENGTH_KIND_SCELL,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            let mut spy = LengthSpy::new(length_args(&[]), Ok(512));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_BUFFER_TOO_SMALL, layout, true),
                LengthReturnVerdict::Value(512),
                "{layout:?}: S-cell BUFFER_TOO_SMALL reads"
            );
            assert_eq!(spy.reads.as_slice(), &[cell]);
            let snapshot = EvidenceStart {
                ev_cell: 256,
                ev_ts_ns: 0x3030,
                ev_kind: LENGTH_KIND_VSCALAR,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            let mut spy = LengthSpy::new(length_args(&[]), Ok(512));
            assert_eq!(
                spy.run_return(&snapshot, Some(0x3030), CKR_BUFFER_TOO_SMALL, layout, true),
                LengthReturnVerdict::Unavailable,
                "{layout:?}: V-scalar admits CKR_OK alone"
            );
            assert!(spy.reads.is_empty());
        }
    }

    /// PENDING never reads (async results stay unavailable); failure
    /// RVs never read; SIGNATURE_INVALID never admits a verify scalar
    /// (K2: a provider may fail fast on a length mismatch, so a
    /// rejected input length is ambiguous evidence).
    #[test]
    fn length_return_refuses_pending_failures_and_signature_invalid() {
        use super::CKR_SIGNATURE_INVALID;
        // PKCS#11 v2.40 CKR values used below: 5 GENERAL_ERROR,
        // 0x30 ARGUMENTS_BAD, 0xC0 SIGNATURE_INVALID, 516 PENDING.
        assert_eq!(CKR_SIGNATURE_INVALID, 192);
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for kind in [LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR] {
                let evidence = EvidenceStart {
                    ev_cell: if kind == LENGTH_KIND_SCELL {
                        0x20_0000
                    } else {
                        256
                    },
                    ev_ts_ns: 0x3030,
                    ev_kind: kind,
                    ev_layout: layout_code(layout),
                    ev_flags: 0,
                    reserved: [0; 12],
                };
                for rv in [CKR_PENDING, 5, 0x30, CKR_SIGNATURE_INVALID] {
                    let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
                    assert_eq!(
                        spy.run_return(&evidence, Some(0x3030), rv, layout, true),
                        LengthReturnVerdict::Unavailable,
                        "{layout:?} kind {kind}: RV {rv:#x} never reads"
                    );
                    assert!(
                        spy.reads.is_empty(),
                        "{layout:?} kind {kind}: RV {rv:#x} zero reads"
                    );
                }
            }
        }
    }

    /// A refused owned-lifetime join maps to unavailable with zero
    /// reads on every RV, however the adapter was reached.
    #[test]
    fn length_return_requires_owned_lifetime() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            for kind in [LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR] {
                let evidence = EvidenceStart {
                    ev_cell: 0x20_0000,
                    ev_ts_ns: 0x3030,
                    ev_kind: kind,
                    ev_layout: layout_code(layout),
                    ev_flags: 0,
                    reserved: [0; 12],
                };
                for rv in [CKR_OK, CKR_BUFFER_TOO_SMALL] {
                    let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
                    assert_eq!(
                        spy.run_return(&evidence, Some(0x3030), rv, layout, false),
                        LengthReturnVerdict::Unavailable,
                        "{layout:?} kind {kind}: unjoined never reads"
                    );
                    assert!(spy.reads.is_empty());
                }
            }
        }
    }

    /// The stash binds on the START row `ts_ns` (fix9 R4): a match
    /// reads, while a mismatch, a missing START row or a layout skew
    /// reports `StashMismatch` with zero reads (delete + count, never
    /// a guessed length).
    #[test]
    fn length_return_binds_start_timestamp() {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let evidence = EvidenceStart {
                ev_cell: 0x20_0000,
                ev_ts_ns: 0x3030,
                ev_kind: LENGTH_KIND_SCELL,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            // Match reads.
            let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_OK, layout, true),
                LengthReturnVerdict::Value(256)
            );
            // Mismatch, missing START row, and layout skew mismatch.
            for start in [Some(0x3031), Some(0), None] {
                let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
                assert_eq!(
                    spy.run_return(&evidence, start, CKR_OK, layout, true),
                    LengthReturnVerdict::StashMismatch,
                    "{layout:?} start {start:?}: mismatch"
                );
                assert!(spy.reads.is_empty(), "{layout:?}: mismatch reads nothing");
            }
            let other = match layout {
                LinuxLayout::Lp64 => LinuxLayout::Ilp32,
                LinuxLayout::Ilp32 => LinuxLayout::Lp64,
            };
            let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_OK, other, true),
                LengthReturnVerdict::StashMismatch,
                "{layout:?}: layout skew mismatches"
            );
            assert!(spy.reads.is_empty());
            // V-scalars bind the same stamp.
            let snapshot = EvidenceStart {
                ev_cell: 256,
                ev_ts_ns: 0x3030,
                ev_kind: LENGTH_KIND_VSCALAR,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            let mut spy = LengthSpy::new(length_args(&[]), Err(()));
            assert_eq!(
                spy.run_return(&snapshot, Some(0x9999), CKR_OK, layout, true),
                LengthReturnVerdict::StashMismatch,
                "{layout:?}: V mismatch"
            );
        }
    }

    /// Return-side hostile widths: an ia32 value with high bits is
    /// unavailable (never truncated), while LP64 values pass
    /// full-width — no return cap manufactures small lengths.
    #[test]
    fn length_return_refuses_hostile_widths() {
        let cell = 0x20_0000u64;
        let evidence = EvidenceStart {
            ev_cell: cell,
            ev_ts_ns: 0x3030,
            ev_kind: LENGTH_KIND_SCELL,
            ev_layout: OBJECT_LAYOUT_ILP32,
            ev_flags: 0,
            reserved: [0; 12],
        };
        let mut spy = LengthSpy::new(length_args(&[]), Ok(256 | (1 << 32)));
        assert_eq!(
            spy.run_return(&evidence, Some(0x3030), CKR_OK, LinuxLayout::Ilp32, true),
            LengthReturnVerdict::Unavailable,
            "ia32 high-bit value refuses"
        );
        let evidence = EvidenceStart {
            ev_layout: OBJECT_LAYOUT_LP64,
            ..evidence
        };
        for value in [256 | (1 << 16), 256 | (1 << 32), 1 << 40] {
            let mut spy = LengthSpy::new(length_args(&[]), Ok(value));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_OK, LinuxLayout::Lp64, true),
                LengthReturnVerdict::Value(value),
                "LP64 value {value:#x} passes full-width"
            );
        }
        // Unknown stash kinds refuse with zero reads.
        for kind in [0, 3, 99, u8::MAX] {
            let evidence = EvidenceStart {
                ev_kind: kind,
                ..evidence
            };
            let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
            assert_eq!(
                spy.run_return(&evidence, Some(0x3030), CKR_OK, LinuxLayout::Lp64, true),
                LengthReturnVerdict::Unavailable,
                "kind {kind} refuses"
            );
            assert!(spy.reads.is_empty());
        }
    }

    /// The stash row is exactly 32 bytes with pinned offsets: the
    /// retained cell/snapshot, the START stamp, kind + layout + flags,
    /// and zero reserved. The BPF map and the stop scrub share this
    /// shape; any drift fails here first.
    #[test]
    fn evidence_start_layout_is_32_bytes() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<EvidenceStart>(), 32);
        assert_eq!(align_of::<EvidenceStart>(), 8);
        assert_eq!(offset_of!(EvidenceStart, ev_cell), 0);
        assert_eq!(offset_of!(EvidenceStart, ev_ts_ns), 8);
        assert_eq!(offset_of!(EvidenceStart, ev_kind), 16);
        assert_eq!(offset_of!(EvidenceStart, ev_layout), 17);
        assert_eq!(offset_of!(EvidenceStart, ev_flags), 18);
        assert_eq!(offset_of!(EvidenceStart, reserved), 20);
        let zeroed = EvidenceStart::default();
        assert_eq!(zeroed.ev_cell, 0);
        assert_eq!(zeroed.ev_ts_ns, 0);
        assert_eq!(zeroed.ev_kind, 0);
        assert_eq!(zeroed.ev_layout, 0);
        assert_eq!(zeroed.ev_flags, 0);
        assert_eq!(zeroed.reserved, [0; 12]);
    }

    /// The `INFO_START` stash row: one retained info pointer plus the
    /// snapshotted slot/mechanism scalars per in-flight call at an
    /// info endpoint (spec §17.4). Exactly 32 bytes; the BPF map and
    /// the stop scrub share this shape. Holds raw target words:
    /// deliberately no `Debug` (like the other stash rows, it must
    /// never be logged verbatim).
    #[test]
    fn info_start_is_32_bytes_with_named_offsets() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<InfoStart>(), 32);
        assert_eq!(align_of::<InfoStart>(), 8);
        assert_eq!(offset_of!(InfoStart, info_ptr), 0);
        assert_eq!(offset_of!(InfoStart, slot), 8);
        assert_eq!(offset_of!(InfoStart, mechanism), 16);
        assert_eq!(offset_of!(InfoStart, kind), 24);
        assert_eq!(offset_of!(InfoStart, layout), 25);
        assert_eq!(offset_of!(InfoStart, reserved), 26);
        let zeroed = InfoStart::default();
        assert_eq!(zeroed.info_ptr, 0);
        assert_eq!(zeroed.slot, 0);
        assert_eq!(zeroed.mechanism, 0);
        assert_eq!(zeroed.kind, 0);
        assert_eq!(zeroed.layout, 0);
        assert_eq!(zeroed.reserved, [0; 6]);
    }

    /// Scripted entry-argument table plus a fake target memory window
    /// for the info adapters. Register fetches resolve from `args`;
    /// byte reads resolve from `memory` at `base` (anything outside
    /// the window, or with `fail` set, faults); `reads` logs every
    /// (address, length) pair in order.
    struct InfoSpy {
        args: [(u8, Option<u64>); 7],
        fetches: Vec<u8>,
        reads: Vec<(u64, usize)>,
        base: u64,
        memory: Vec<u8>,
        fail: bool,
    }

    impl InfoSpy {
        fn new(args: [(u8, Option<u64>); 7], base: u64, memory: Vec<u8>) -> Self {
            Self {
                args,
                fetches: Vec::new(),
                reads: Vec::new(),
                base,
                memory,
                fail: false,
            }
        }

        fn run_entry(&mut self, out: &mut InfoStart, kind: u8, layout: LinuxLayout) -> bool {
            let args = &self.args;
            let fetches = &mut self.fetches;
            let mut fetch = |index: u8| {
                fetches.push(index);
                args.iter()
                    .find(|(slot, _)| *slot == index)
                    .and_then(|(_, value)| *value)
            };
            adapter_info_entry(out, kind, layout, &mut fetch)
        }

        fn run_return(
            &mut self,
            stash: &InfoStart,
            rv: u64,
            layout: LinuxLayout,
            payload: &mut [u8; 120],
        ) -> InfoReturnVerdict {
            let reads = &mut self.reads;
            let base = self.base;
            let memory = &self.memory;
            let fail = self.fail;
            let mut reader =
                crate::FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                    reads.push((address, out.len()));
                    if fail {
                        return Err(());
                    }
                    let start = address.checked_sub(base).ok_or(())? as usize;
                    let end = start.checked_add(out.len()).ok_or(())?;
                    let window = memory.get(start..end).ok_or(())?;
                    out.copy_from_slice(window);
                    Ok(())
                });
            adapter_info_return(stash, rv, layout, payload, &mut reader)
        }
    }

    fn info_args(pairs: &[(u8, Option<u64>)]) -> [(u8, Option<u64>); 7] {
        let mut args = [
            (0, None),
            (1, None),
            (2, None),
            (3, None),
            (4, None),
            (5, None),
            (6, None),
        ];
        for (index, value) in pairs {
            args[*index as usize] = (*index, *value);
        }
        args
    }

    fn info_layout_code(layout: LinuxLayout) -> u8 {
        match layout {
            LinuxLayout::Lp64 => crate::inventory_info::INFO_LAYOUT_LP64,
            LinuxLayout::Ilp32 => crate::inventory_info::INFO_LAYOUT_ILP32,
        }
    }

    fn assert_info_zeroed(out: &InfoStart, context: &str) {
        assert_eq!(out.info_ptr, 0, "{context}: pointer");
        assert_eq!(out.slot, 0, "{context}: slot");
        assert_eq!(out.mechanism, 0, "{context}: mechanism");
        assert_eq!(out.kind, 0, "{context}: kind");
        assert_eq!(out.layout, 0, "{context}: layout");
        assert_eq!(out.reserved, [0; 6], "{context}: reserved");
    }

    /// Every kind (LP64 + ia32): a non-NULL pointer with a readable
    /// full span retains, stamping the pointer, the per-kind
    /// slot/mechanism snapshots, the kind and the layout. The entry
    /// reads nothing from the target.
    #[test]
    fn adapter_info_entry_retains_pointer_and_scalars() {
        use crate::inventory_info::{INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
        use crate::LinuxLayout::{Ilp32, Lp64};
        for (kind, layout, args, slot, mechanism) in [
            (
                INFO_KIND_PROVIDER,
                Lp64,
                info_args(&[(0, Some(0x1000))]),
                0,
                0,
            ),
            (
                INFO_KIND_PROVIDER,
                Ilp32,
                info_args(&[(0, Some(0x1000))]),
                0,
                0,
            ),
            (
                INFO_KIND_TOKEN,
                Lp64,
                info_args(&[(0, Some(5)), (1, Some(0x2000))]),
                5,
                0,
            ),
            (
                INFO_KIND_TOKEN,
                Ilp32,
                info_args(&[(0, Some(5)), (1, Some(0x2000))]),
                5,
                0,
            ),
            (
                INFO_KIND_MECHANISM,
                Lp64,
                info_args(&[(0, Some(7)), (1, Some(0x1082)), (2, Some(0x3000))]),
                7,
                0x1082,
            ),
            (
                INFO_KIND_MECHANISM,
                Ilp32,
                info_args(&[(0, Some(7)), (1, Some(0x1082)), (2, Some(0x3000))]),
                7,
                0x1082,
            ),
        ] {
            let mut spy = InfoSpy::new(args, 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(spy.run_entry(&mut out, kind, layout), "kind {kind} retains");
            assert_eq!(
                out.info_ptr,
                spy.args
                    .iter()
                    .find_map(|(slot, value)| {
                        if *slot == crate::inventory_info::info_pointer_arg(kind).unwrap() {
                            *value
                        } else {
                            None
                        }
                    })
                    .unwrap()
            );
            assert_eq!(out.slot, slot, "kind {kind}: slot snapshot");
            assert_eq!(out.mechanism, mechanism, "kind {kind}: mechanism snapshot");
            assert_eq!(out.kind, kind, "kind {kind}: kind stamp");
            assert_eq!(
                out.layout,
                info_layout_code(layout),
                "kind {kind}: layout stamp"
            );
            assert_eq!(out.reserved, [0; 6], "kind {kind}: reserved");
            assert!(spy.reads.is_empty(), "kind {kind}: the entry reads nothing");
        }
    }

    /// Kind zero (usage-only or return-deferred endpoint) and unknown
    /// kinds retain nothing with zero reads.
    #[test]
    fn adapter_info_entry_refuses_zero_and_unknown_kind() {
        use crate::LinuxLayout::Lp64;
        for kind in [0, 4, 9, 255] {
            let mut spy = InfoSpy::new(info_args(&[(0, Some(0x1000))]), 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(!spy.run_entry(&mut out, kind, Lp64), "kind {kind} refuses");
            assert_info_zeroed(&out, "kind {kind}");
            assert!(spy.reads.is_empty(), "kind {kind}: zero reads");
        }
    }

    /// Entry argument allowlist (spec §17.1, allowlist-v3 named
    /// positions): the BPF wrapper loads exactly provider {0}, token
    /// {0,1} and mechanism {0,1,2}, and nothing for kind 0 or
    /// unknown kinds. The adapter's fetch spy requests only those
    /// positions on every signature, so no caller word outside the
    /// authorized signature is ever acquired.
    #[test]
    fn info_entry_loads_only_its_kinds_named_positions() {
        use crate::inventory_info::{
            info_uses_arg, INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN,
        };
        use crate::LinuxLayout::{Ilp32, Lp64};
        for (kind, allowed) in [
            (INFO_KIND_PROVIDER, vec![0u8]),
            (INFO_KIND_TOKEN, vec![0u8, 1]),
            (INFO_KIND_MECHANISM, vec![0u8, 1, 2]),
        ] {
            for index in 0..6u8 {
                assert_eq!(
                    info_uses_arg(kind, index),
                    allowed.contains(&index),
                    "kind {kind} index {index}"
                );
            }
        }
        for kind in [0u8, 4, 9, 255] {
            for index in 0..6u8 {
                assert!(
                    !info_uses_arg(kind, index),
                    "refused kind {kind} loads nothing (index {index})"
                );
            }
            let mut spy = InfoSpy::new(info_args(&[(0, Some(0x1000))]), 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(!spy.run_entry(&mut out, kind, Lp64));
            assert!(
                spy.fetches.is_empty(),
                "refused kind {kind} fetches nothing"
            );
        }
        // All three signatures on both ABIs: every adapter fetch
        // lands inside the kind's allowed set.
        for (kind, layout, args, allowed) in [
            (
                INFO_KIND_PROVIDER,
                Lp64,
                info_args(&[(0, Some(0x1000))]),
                vec![0u8],
            ),
            (
                INFO_KIND_PROVIDER,
                Ilp32,
                info_args(&[(0, Some(0x1000))]),
                vec![0u8],
            ),
            (
                INFO_KIND_TOKEN,
                Lp64,
                info_args(&[(0, Some(5)), (1, Some(0x2000))]),
                vec![0u8, 1],
            ),
            (
                INFO_KIND_TOKEN,
                Ilp32,
                info_args(&[(0, Some(5)), (1, Some(0x2000))]),
                vec![0u8, 1],
            ),
            (
                INFO_KIND_MECHANISM,
                Lp64,
                info_args(&[(0, Some(7)), (1, Some(0x1082)), (2, Some(0x3000))]),
                vec![0u8, 1, 2],
            ),
            (
                INFO_KIND_MECHANISM,
                Ilp32,
                info_args(&[(0, Some(7)), (1, Some(0x1082)), (2, Some(0x3000))]),
                vec![0u8, 1, 2],
            ),
        ] {
            let mut spy = InfoSpy::new(args, 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(spy.run_entry(&mut out, kind, layout), "kind {kind} retains");
            for fetch in &spy.fetches {
                assert!(
                    allowed.contains(fetch),
                    "kind {kind}: fetch {fetch} outside {allowed:?}"
                );
            }
            let mut fetched = spy.fetches.clone();
            fetched.sort();
            assert_eq!(fetched, allowed, "kind {kind}: exact fetch set");
        }
    }

    /// NULL info pointers retain nothing (the return then finds no
    /// row and counts the named unmatched return, never a record).
    #[test]
    fn adapter_info_entry_refuses_null_pointer() {
        use crate::inventory_info::{INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
        use crate::LinuxLayout::{Ilp32, Lp64};
        for (kind, layout, args) in [
            (INFO_KIND_PROVIDER, Lp64, info_args(&[(0, Some(0))])),
            (
                INFO_KIND_TOKEN,
                Ilp32,
                info_args(&[(0, Some(5)), (1, Some(0))]),
            ),
            (
                INFO_KIND_MECHANISM,
                Lp64,
                info_args(&[(0, Some(7)), (1, Some(1)), (2, Some(0))]),
            ),
        ] {
            let mut spy = InfoSpy::new(args, 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(
                !spy.run_entry(&mut out, kind, layout),
                "kind {kind} refuses NULL"
            );
            assert_info_zeroed(&out, "kind {kind}");
        }
    }

    /// The full-span guard: a pointer whose per-ABI struct span
    /// overflows the address space (or the ia32 4 GiB window)
    /// retains nothing.
    #[test]
    fn adapter_info_entry_refuses_unreadable_span() {
        use crate::inventory_info::{INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
        use crate::LinuxLayout::{Ilp32, Lp64};
        for (kind, layout, args) in [
            (INFO_KIND_PROVIDER, Lp64, info_args(&[(0, Some(u64::MAX))])),
            (
                INFO_KIND_TOKEN,
                Lp64,
                info_args(&[(0, Some(1)), (1, Some(u64::MAX - 100))]),
            ),
            (
                INFO_KIND_TOKEN,
                Ilp32,
                info_args(&[(0, Some(1)), (1, Some(0x1_0000_0000))]),
            ),
            (
                INFO_KIND_MECHANISM,
                Ilp32,
                info_args(&[(0, Some(1)), (1, Some(2)), (2, Some(0xFFFF_FFF5))]),
            ),
        ] {
            let mut spy = InfoSpy::new(args, 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(
                !spy.run_entry(&mut out, kind, layout),
                "kind {kind} refuses the unreadable span"
            );
            assert_info_zeroed(&out, "kind {kind}");
        }
    }

    /// Missing slot/mechanism scalars retain nothing: without the
    /// snapshot the return has no header words.
    #[test]
    fn adapter_info_entry_refuses_missing_scalars() {
        use crate::inventory_info::{INFO_KIND_MECHANISM, INFO_KIND_TOKEN};
        use crate::LinuxLayout::{Ilp32, Lp64};
        for (kind, layout, args) in [
            (INFO_KIND_TOKEN, Lp64, info_args(&[(1, Some(0x2000))])),
            (
                INFO_KIND_MECHANISM,
                Ilp32,
                info_args(&[(1, Some(2)), (2, Some(0x3000))]),
            ),
            (
                INFO_KIND_MECHANISM,
                Lp64,
                info_args(&[(0, Some(7)), (2, Some(0x3000))]),
            ),
        ] {
            let mut spy = InfoSpy::new(args, 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(
                !spy.run_entry(&mut out, kind, layout),
                "kind {kind} refuses the missing scalar"
            );
            assert_info_zeroed(&out, "kind {kind}");
        }
    }

    /// Hostile widths: an ia32 scalar above `u32::MAX` is never a
    /// slot or mechanism id and retains nothing.
    #[test]
    fn adapter_info_entry_refuses_hostile_widths() {
        use crate::inventory_info::{INFO_KIND_MECHANISM, INFO_KIND_TOKEN};
        use crate::LinuxLayout::Ilp32;
        for (kind, args) in [
            (
                INFO_KIND_TOKEN,
                info_args(&[(0, Some(0x1_0000_0005)), (1, Some(0x2000))]),
            ),
            (
                INFO_KIND_MECHANISM,
                info_args(&[(0, Some(7)), (1, Some(u64::MAX)), (2, Some(0x3000))]),
            ),
        ] {
            let mut spy = InfoSpy::new(args, 0x1000, vec![0u8; 512]);
            let mut out = InfoStart::default();
            assert!(
                !spy.run_entry(&mut out, kind, Ilp32),
                "kind {kind} refuses the hostile width"
            );
            assert_info_zeroed(&out, "kind {kind}");
        }
    }

    /// Every (kind, layout): `CKR_OK` packs the §17.1 ranges in
    /// struct address order into the payload window with zero slack,
    /// and reports the exact payload length. Struct bytes below are
    /// built at the transcribed §17.1 offsets with sentinel excluded
    /// bytes between the ranges.
    #[test]
    fn adapter_info_return_packs_ranges_on_ok() {
        use crate::inventory_info::{INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
        use crate::object_capture::CKR_OK;
        use crate::LinuxLayout::{Ilp32, Lp64};
        // (kind, layout, span, ranges, payload length).
        type PackCase<'a> = (u8, LinuxLayout, usize, &'a [(usize, usize)], u8);
        let cases: [PackCase<'_>; 6] = [
            (INFO_KIND_PROVIDER, Lp64, 88, &[(0, 34), (40, 42)], 76),
            (INFO_KIND_PROVIDER, Ilp32, 76, &[(0, 34), (36, 38)], 72),
            (
                INFO_KIND_TOKEN,
                Lp64,
                208,
                &[(32, 48), (96, 8), (136, 16), (184, 4)],
                76,
            ),
            (
                INFO_KIND_TOKEN,
                Ilp32,
                160,
                &[(32, 48), (96, 4), (116, 8), (140, 4)],
                64,
            ),
            (INFO_KIND_MECHANISM, Lp64, 24, &[(0, 24)], 24),
            (INFO_KIND_MECHANISM, Ilp32, 12, &[(0, 12)], 12),
        ];
        for (kind, layout, span, ranges, len) in cases {
            let base = 0x4000u64;
            let mut memory = vec![0xAAu8; span];
            for (index, byte) in memory.iter_mut().enumerate() {
                *byte = (index % 251) as u8;
            }
            let stash = InfoStart {
                info_ptr: base,
                slot: 3,
                mechanism: if kind == INFO_KIND_MECHANISM {
                    0x1050
                } else {
                    0
                },
                kind,
                layout: info_layout_code(layout),
                reserved: [0; 6],
            };
            let mut spy = InfoSpy::new(info_args(&[]), base, memory.clone());
            let mut payload = [0xCCu8; 120];
            let verdict = spy.run_return(&stash, CKR_OK, layout, &mut payload);
            assert_eq!(verdict, InfoReturnVerdict::Emit(len), "kind {kind}");
            let mut expected = [0u8; 120];
            let mut dst = 0usize;
            for (off, range_len) in ranges {
                expected[dst..dst + range_len].copy_from_slice(&memory[*off..off + range_len]);
                dst += range_len;
            }
            assert_eq!(dst, usize::from(len), "kind {kind}: packed length");
            assert_eq!(
                payload, expected,
                "kind {kind}: packed ranges with zero slack"
            );
            assert_eq!(
                spy.reads.len(),
                ranges.len(),
                "kind {kind}: one read per range"
            );
        }
    }

    /// Any non-OK return (a failed call such as `CKR_TOKEN_NOT_PRESENT`
    /// on a polled empty slot, and explicitly `BUFFER_TOO_SMALL`: info
    /// structs have no query shape) resolves silent with zero reads:
    /// the caller deletes the row and emits no record.
    #[test]
    fn adapter_info_return_silent_on_failure_rv() {
        use crate::inventory_info::INFO_KIND_TOKEN;
        use crate::object_capture::{CKR_BUFFER_TOO_SMALL, CKR_OK};
        use crate::LinuxLayout::Lp64;
        let _ = CKR_OK;
        for rv in [1, 3, 0xE0, CKR_BUFFER_TOO_SMALL, 336, u64::MAX] {
            let stash = InfoStart {
                info_ptr: 0x4000,
                slot: 3,
                mechanism: 0,
                kind: INFO_KIND_TOKEN,
                layout: info_layout_code(Lp64),
                reserved: [0; 6],
            };
            let mut spy = InfoSpy::new(info_args(&[]), 0x4000, vec![7u8; 208]);
            let mut payload = [0xCCu8; 120];
            let verdict = spy.run_return(&stash, rv, Lp64, &mut payload);
            assert_eq!(verdict, InfoReturnVerdict::Silent, "rv {rv:#x}");
            assert!(spy.reads.is_empty(), "rv {rv:#x}: zero reads");
        }
    }

    /// `CKR_OK` with unreadable bytes (the page left between entry
    /// and return) resolves unavailable with a zeroed payload: the
    /// caller emits the status-1 record, which joins to nothing.
    #[test]
    fn adapter_info_return_unavailable_when_bytes_unreadable() {
        use crate::inventory_info::INFO_KIND_PROVIDER;
        use crate::object_capture::CKR_OK;
        use crate::LinuxLayout::Lp64;
        let stash = InfoStart {
            info_ptr: 0x4000,
            slot: 0,
            mechanism: 0,
            kind: INFO_KIND_PROVIDER,
            layout: info_layout_code(Lp64),
            reserved: [0; 6],
        };
        let mut spy = InfoSpy::new(info_args(&[]), 0x4000, vec![7u8; 88]);
        spy.fail = true;
        let mut payload = [0xCCu8; 120];
        let verdict = spy.run_return(&stash, CKR_OK, Lp64, &mut payload);
        assert_eq!(verdict, InfoReturnVerdict::Unavailable);
        assert_eq!(payload, [0u8; 120]);
    }

    /// A return whose layout disagrees with the retained row, or
    /// whose kind is unknown, mismatches: the caller deletes the row,
    /// counts the named mismatch and emits no record.
    #[test]
    fn adapter_info_return_mismatch_on_skewed_row() {
        use crate::inventory_info::INFO_KIND_TOKEN;
        use crate::object_capture::CKR_OK;
        use crate::LinuxLayout::{Ilp32, Lp64};
        let skewed = InfoStart {
            info_ptr: 0x4000,
            slot: 3,
            mechanism: 0,
            kind: INFO_KIND_TOKEN,
            layout: info_layout_code(Lp64),
            reserved: [0; 6],
        };
        let mut spy = InfoSpy::new(info_args(&[]), 0x4000, vec![7u8; 208]);
        let mut payload = [0xCCu8; 120];
        assert_eq!(
            spy.run_return(&skewed, CKR_OK, Ilp32, &mut payload),
            InfoReturnVerdict::StashMismatch
        );
        let unknown = InfoStart { kind: 9, ..skewed };
        assert_eq!(
            spy.run_return(&unknown, CKR_OK, Lp64, &mut payload),
            InfoReturnVerdict::StashMismatch
        );
        assert!(spy.reads.is_empty(), "mismatches read nothing");
    }

    #[test]
    fn live_set_tracks_nested_calls_lifo() {
        let mut set = InfoLiveSet::default();
        assert!(set.is_empty());
        assert!(set.push_slot(5));
        assert!(set.push_slot(9));
        assert!(!set.is_empty());
        assert!(!set.pop_top_if(5), "the top is 9, not 5");
        assert_eq!(set.len, 2);
        assert!(set.pop_top_if(9));
        assert!(set.pop_top_if(5));
        assert!(set.is_empty());
        assert!(!set.pop_top_if(5), "empty pops change nothing");
    }

    #[test]
    fn live_set_refuses_past_depth_and_keeps_seven() {
        let mut set = InfoLiveSet::default();
        for endpoint in 0..INFO_LIVE_DEPTH as u32 {
            assert!(set.push_slot(endpoint));
        }
        assert!(!set.push_slot(99), "the eighth nest is refused");
        assert_eq!(set.len, INFO_LIVE_DEPTH as u32);
        assert_eq!(set.slots, [0, 1, 2, 3, 4, 5, 6]);
        for endpoint in (0..INFO_LIVE_DEPTH as u32).rev() {
            assert!(set.pop_top_if(endpoint));
        }
        assert!(set.is_empty());
    }

    #[test]
    fn live_set_nested_same_slot_needs_two_pops() {
        // Same-slot overwrite: one stash row, two tracked pushes;
        // the inner return releases one, the outer releases the
        // other (rowless, drained as a no-op at exit).
        let mut set = InfoLiveSet::default();
        assert!(set.push_slot(5));
        assert!(set.push_slot(5));
        assert!(set.pop_top_if(5));
        assert!(!set.is_empty());
        assert!(set.pop_top_if(5));
        assert!(set.is_empty());
    }

    #[test]
    fn live_set_unpushed_return_leaves_ancestors_alone() {
        // An entry that never pushed (out-of-scope, revoked kind,
        // refused insert) has a return for a slot that is either
        // absent or an ancestor's: the pop must not disturb it.
        let mut set = InfoLiveSet::default();
        assert!(set.push_slot(5));
        assert!(!set.pop_top_if(7), "foreign slot pops change nothing");
        assert_eq!(set.len, 1);
        assert_eq!(set.slots[0], 5);
    }
}
