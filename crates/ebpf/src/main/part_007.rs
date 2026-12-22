// Always inlined: a 16-byte `Result` return must never cross a BPF
// subprogram boundary (the 7.4 verifier rejects the caller-stack
// out-pointer in R2). The `subprog_return_shape` test enforces this.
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
