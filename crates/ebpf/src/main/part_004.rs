fn loader_cookie_of(ctx: &ProbeContext) -> u64 {
    unsafe { helpers::bpf_get_attach_cookie(ctx.as_ptr()) }
}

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
    // After the leader's exit record, which still reads the note.
    #[cfg(not(feature = "inventory-only"))]
    unsafe {
        p11_instance_exit();
    }
    stop_gate_leave();
    rc
}

#[cfg(p11scope_birth_marker)]
#[cfg(not(any(feature = "inventory-only", feature = "counter-broad")))]
use p11scope_ebpf_common::OWNER_CLEANUP_ABANDONED_START;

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
    // A thread of the kernel runs no program: its end would count as a
    // program that nobody had read.
    if unsafe { p11_exec_kernel_thread() } != 0 {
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
