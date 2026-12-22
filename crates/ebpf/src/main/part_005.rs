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
#[cfg(not(feature = "inventory-only"))]
#[inline(always)]
fn entry_ret_sp(ctx: &ProbeContext, layout: LinuxLayout) -> u32 {
    let word = if matches!(layout, LinuxLayout::Ilp32) { 4 } else { 8 };
    // SAFETY: the probe context's register snapshot.
    nest_ret_sp(unsafe { (*ctx.regs).rsp }, word)
}

/// The stack pointer this return probe observes: the nesting
/// identity its entry stored (see [`entry_ret_sp`]).
#[cfg(not(feature = "inventory-only"))]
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
