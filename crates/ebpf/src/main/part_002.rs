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
