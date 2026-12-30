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

/// A size question as one private record: the process, the time and the
/// hook symbol only. No count is read, no list content and no pointer value
/// leaves the kernel, and nothing is paused: there is no table to read.
/// Straight-line code, no loop and no map beyond the shared reservation.
/// Outlined: the interface-tail object contract keeps ring relocations out
/// of the return hook itself, as with the shared emit path.
#[inline(never)]
fn emit_interface_list_size(entry_key: &StateKey, scope: ScopeAuth) {
    let Some(symbol_id) = export_symbol_id(entry_key.attach_cookie) else {
        bump_discovery_counter(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES);
        return;
    };
    let Some(mut entry) = reserve_discovery() else {
        return;
    };
    let raw = entry.as_mut_ptr();
    // SAFETY: the shared initializer completed before every field write.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*raw).kind),
            DISCOVERY_KIND_INTERFACE_LIST_SIZE,
        );
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*raw).symbol_id), symbol_id);
    }
    finish_discovery_record(
        entry,
        scope,
        false,
        helpers::bpf_get_current_pid_tgid(),
        0,
    );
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
    let Some(scope) = scope else {
        return 0;
    };
    let rv = normalize_target_word(ctx.ret(), layout);
    if rv != 0 {
        return 0;
    }
    if state.arg0 == 0 {
        // A size question: CKR_OK with a NULL list pointer. It hands out no
        // list, so no call can go through an unseen one — but the call was
        // counted, and the report must not read it as an unseen list.
        emit_interface_list_size(&entry_key, scope);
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
