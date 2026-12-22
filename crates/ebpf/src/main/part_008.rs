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
fn object_entry_kem(
    ctx: &ProbeContext,
    side: Option<&mut ObjectStart>,
    layout: LinuxLayout,
    entry_capture: u32,
    null_cancel: bool,
) -> bool {
    let descriptor = side.as_ref().map_or(0, |s| s.descriptor_index);
    let row = OBJECT_DESCRIPTORS.get(descriptor);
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
            let rsp = unsafe { (*ctx.regs).rsp as u64 };
            match object_result_arg7_address(row, rsp, layout) {
                Some(addr) => read_word(addr, layout).ok().unwrap_or(0),
                None => return false,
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
#[cfg(not(feature = "inventory-only"))]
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
