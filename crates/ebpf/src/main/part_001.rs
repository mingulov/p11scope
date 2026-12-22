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

#[inline(always)]
fn probe_layout(ctx: &ProbeContext) -> Option<LinuxLayout> {
    target_layout_from_cs(unsafe { (*ctx.regs).cs as u64 })
}

#[inline(always)]
fn ret_probe_layout(ctx: &RetProbeContext) -> Option<LinuxLayout> {
    target_layout_from_cs(unsafe { (*ctx.regs).cs as u64 })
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
