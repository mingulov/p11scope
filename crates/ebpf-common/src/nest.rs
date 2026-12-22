//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Same-object nesting suppression (v081-fips-double-count). A provider
//! whose exported table entry calls another probed entry of the same
//! provider object (NSS FIPS `FC_*` wrappers calling the `C_*`/`NSC_*`
//! implementation) fires two probes for one application call. Both
//! probes share the canonical name, so per-name totals inflate ~2x.
//! This module is the shared decision: pure over the thread's tracked
//! frames, so the BPF programs and the host tests run the same logic.
//!
//! Rule: each application call counts once, at the outermost entry the
//! application called. A nested same-object call on the same thread is
//! internal: the entry suppresses it (no `STATS`, no `START`, no ring
//! record) and its return leaves silently. A nested call into a
//! *different* object still counts (the p11-kit proxy -> backend shape
//! stays split at render by the forwarding-layer logic, never
//! suppressed here). Sequential calls through any tables always count.
//!
//! Tail-jump wrappers (kryoptic's exported bootstrap symbols: a tiny
//! body ending in an unconditional jump, never executing a return)
//! fire two entries with one return. Their slots are marked
//! [`NEST_TAIL`] at attach from their bytes; when a return pops a
//! suppressed frame, the cascade discards every tail-marked frame
//! above the live prefix (they will never return) and completes the
//! first counted tail link with this return — the app-called
//! wrapper's own `START` supplies its timestamp, arguments and
//! return context, so the call reports exactly as one wrapper call.
//! Normal (calling) frames never cascade: only tail-marked frames
//! pop without their own return firing.
//!
//! BPF keeps one [`NestState`] per thread (`pid_tgid` key) in the NEST
//! map, deleted when the thread drains and unconditionally at thread
//! exit and exec (`sched_process_exit`/`sched_process_exec`, before
//! any leader/scope check): a dead thread's row can never meet a
//! recycled TID, because the kernel runs the exit hook before the
//! TID is reusable and no probe of the exiting thread can fire after
//! it, and an exec with in-flight calls (same TID, new image, calls
//! never return) drops its stranded frames the same way. Returns pop
//! only the top entry whose identity is exactly their own (slot and
//! return stack pointer, see [`NestFrame::ret_sp`]); anything else
//! falls through to the legacy path, so a missed entry behaves
//! exactly as before this suppression existed. Frames abandoned
//! without their returns (longjmp, unwinding) are discarded at the
//! next shallower entry or return. A missed return (entry observed, return probe gone
//! before it fires) would stick its frame; attach never leaves an
//! entry without its return and replacement/retirement gate on
//! native ownership quiescence. Out-of-band link death, the kernel's
//! 64-uretprobe task cap, or a multi-group rebuild detaching
//! surviving member links mid-call can strand one. An unmarked tail-jump wrapper strands frames
//! the same way; the unsettled breaker ([`NEST_UNSETTLED_TRIP`])
//! drains the row and counts legacy with untracked evidence when
//! 256 suppressed-or-overflow entries pile without returns, instead
//! of suppressing silently past the trip. Balanced traffic — however
//! many sequential internal calls — discharges as fast as it feeds and never trips.
//!
//! Accepted residual: a stuck frame with only balanced later traffic
//! is event-for-event identical to a live outer with genuine
//! internal calls, so no online rule separates them and that shape
//! suppresses without tripping (see
//! `balanced_traffic_under_stuck_frame_never_trips`). Only exact
//! tail marking (no stuck frames) or offline reconciliation could
//! close it; the suppressed total stays visible in the evidence.
//!
//! Second window, same family: every top-mismatched return
//! discharges one tally entry, including the return of a balanced
//! unknown-object pair that never fed it (unknown entries skip the
//! tracker; their returns still run `on_return`). Repeated unknown
//! traffic under a live row therefore deflates the tally toward
//! zero and can delay a legitimate trip past 256 (see
//! `unknown_object_returns_deflate_a_stuck_tally`). The trigger
//! needs a disclosed publish failure (a stderr "nesting untracked"
//! note per slot) on a session that also carries unpopped entries,
//! and the failure mode is delayed trip — continued suppression
//! with the total still reported — never a double count.

/// Maximum same-thread in-flight probed frames tracked. Realistic
/// nesting is two deep (an `FC_*` wrapper over its `C_*`
/// implementation, a proxy over its backend); eight leaves room for
/// stacked shims. Past it the entry counts normally and the kernel
/// evidence names the untracked call, never silently.
pub const NEST_DEPTH: usize = 8;

/// NEST map capacity: threads with tracked in-flight calls. A full
/// map counts the entry normally and names it untracked in the
/// kernel evidence.
pub const NEST_ENTRIES: u32 = 4096;

/// `SLOT_OBJECT` value for a slot whose object userspace did not
/// record. Nesting checks are skipped for the slot: its entries never
/// consult the thread state and never push a frame, so behavior is
/// exactly the pre-suppression behavior.
pub const SLOT_OBJECT_UNKNOWN: u32 = 0;

/// `SLOT_OBJECT` bit marking a tail-jump wrapper slot: userspace
/// verified from the slot's bytes that its body transfers control
/// out and never executes a return. The dense object id rides the
/// low 31 bits.
pub const SLOT_OBJECT_TAIL: u32 = 1 << 31;

/// Mask for the dense object id inside a `SLOT_OBJECT` cell.
pub const SLOT_OBJECT_ID_MASK: u32 = !SLOT_OBJECT_TAIL;

/// One tracked in-flight frame: the probed slot, the dense object id
/// userspace recorded for it, and its flags.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NestFrame {
    /// The probed slot (detailed/counter flavors) index.
    pub slot: u32,
    /// Dense object id from `SLOT_OBJECT`; never [`SLOT_OBJECT_UNKNOWN`].
    pub object: u32,
    /// Bit 0 ([`NEST_SUPPRESSED`]): the entry suppressed this frame as
    /// same-object internal. Bit 1 ([`NEST_TAIL`]): the slot is a
    /// tail-jump wrapper that never executes a return. Bits 20-21
    /// ([`NEST_KIND_SHIFT`]): the entry's effective
    /// length-descriptor kind (`0` none, `1` SCELL, `2` VSCALAR),
    /// stored as evidence on the frame. It never decides
    /// suppression: same-object nesting folds once,
    /// unconditionally (see `on_entry`).
    pub flags: u32,
    /// Invocation identity: the low 32 bits of the stack pointer
    /// this invocation's own return probe observes (the entry stack
    /// pointer plus the return-address width: 8 for LP64, 4 for
    /// ILP32). Every entry is consumed only by the return whose
    /// `(slot, ret_sp)` equals its match identity (see
    /// [`NestState::on_return`]). The stack pointer names a frame,
    /// not a moment: one frame hosts a tail-jump or sibling chain
    /// (several entries, returns newest first), and an abandoned
    /// frame (longjmp, unwinding) is reused by later calls. Both
    /// are kept apart in time, never by the stack pointer alone:
    /// an entry or return observing a shallower stack pointer
    /// discards every tracked entry strictly deeper (those
    /// invocations have ended), and an invocation that cannot push
    /// its own frame while the top entry carries its identity
    /// registers a skip on that entry (see [`NEST_SKIP_ONE`]), so
    /// its return is never taken for the older invocation's.
    /// Assumes one stack per thread whose live frames span < 2 GiB, so
    /// the truncated wrapping compare is exact. Probed calls on a second
    /// stack (`sigaltstack`, `swapcontext`) break the order: entries
    /// mostly degrade to discards and legacy returns; a credit across
    /// stacks needs an exact `(slot, ret_sp)` match, i.e. the same slot
    /// at stack pointers equal in their low 32 bits.
    pub ret_sp: u32,
}

/// True when a frame whose return observes `frame_sp` lies strictly
/// deeper on the stack than a return observing `ret_sp`: that
/// invocation has ended (returned or was abandoned) by the time
/// `ret_sp` returns. Wrapping compare over the truncated values,
/// exact under the [`NestFrame::ret_sp`] span bound.
#[inline(always)]
pub fn nest_sp_deeper(frame_sp: u32, ret_sp: u32) -> bool {
    (ret_sp.wrapping_sub(frame_sp) as i32) > 0
}

/// The [`NestFrame::ret_sp`] identity for an entry observed with
/// stack pointer `entry_sp`: the value its own return probe sees
/// after the return instruction pops the return address
/// (`word_bytes`: 8 for LP64 tasks, 4 for ILP32 tasks).
#[inline(always)]
pub fn nest_ret_sp(entry_sp: u64, word_bytes: u32) -> u32 {
    (entry_sp as u32).wrapping_add(word_bytes)
}

/// Frame flag: suppressed as same-object internal (no `STATS`/`START`).
pub const NEST_SUPPRESSED: u32 = 1;
/// Frame flag: a tail-jump wrapper slot (verified at attach: its body
/// transfers control out and never returns).
pub const NEST_TAIL: u32 = 2;
/// Frame flag: a drain-retained entry (see `drain`): a completion
/// record or, with [`NEST_SILENT`], a silencer. Drained entries keep
/// the returning slot in `slot` and the invocation identity in
/// `ret_sp`, carry zero in `object` (so entry scans, which only run
/// for nonzero objects, skip them and nothing suppresses under
/// them), and a record banks its credit slot in
/// `flags >> NEST_CREDIT_SHIFT`. Neither `NEST_SUPPRESSED` nor
/// `NEST_TAIL` is set, so cascades stop at drained entries. Only the
/// exact `(slot, ret_sp)` return consumes one.
pub const NEST_DRAINED: u32 = 4;
/// Frame flag (with [`NEST_DRAINED`]): a silencer — a suppressed
/// invocation that was live at a drain. Its exact return leaves
/// silently (it opened no `START`), so it can never reach the legacy
/// path and consume another invocation's same-slot `START`.
pub const NEST_SILENT: u32 = 8;
/// Bit shift of the slot field in `flags` (bits 4-16, masked by
/// [`NEST_SLOT_FIELD`]): a completion record's banked credit slot,
/// or a folded tail frame's jump-target slot (see [`NEST_FOLDED`]).
/// Slot ids are below `MAX_SLOTS` (at most 2112 in
/// detailed/inventory flavors) or below 8192 in counter-bank
/// flavors, so 13 bits hold any of them.
pub const NEST_CREDIT_SHIFT: u32 = 4;
/// Mask of the slot field at [`NEST_CREDIT_SHIFT`] (13 bits).
pub const NEST_SLOT_FIELD: u32 = 0x1FFF;
/// Entry flag: the entry's match identity is ambiguous past
/// [`NEST_SKIP_MASK`] same-identity skips, so no return consumes it
/// any more (its own return, if it ever comes, runs the legacy
/// path). It stays until a shallower entry or return discards it.
pub const NEST_POISONED: u32 = 1 << 17;
/// Bit shift of an entry's skip count (bits 23-31).
pub const NEST_SKIP_SHIFT: u32 = 23;
/// One skip: an invocation that could not push its own frame
/// (depth overflow, breaker trip, or a second returning target at
/// a folded tail frame) while the top entry carried exactly its
/// return identity. It entered after that entry and returns before
/// it (same frame, newest first), so its return consumes one skip
/// and runs the legacy path; only the entry's own return, after
/// every skip, consumes the entry. A drain carries skips onto the
/// drained entry it keys on the same identity.
pub const NEST_SKIP_ONE: u32 = 1 << NEST_SKIP_SHIFT;
/// Mask of the skip count (nine bits, at most 511 pending skips;
/// one more poisons the entry, see [`NEST_POISONED`]).
pub const NEST_SKIP_MASK: u32 = 0x1FF << NEST_SKIP_SHIFT;
/// Bit shift of the length-descriptor kind stored per frame (see
/// `on_entry`). Values are the `LENGTH_KIND_*` codes (`0` none, `1`
/// SCELL, `2` VSCALAR). Bits 20-21 sit above the completion-record
/// credit (bits 4-16 even for counter-flavor slots below 8192), so
/// completion records — which never carry kinds — read kind none.
pub const NEST_KIND_SHIFT: u32 = 20;
/// Mask of the two kind bits at [`NEST_KIND_SHIFT`].
pub const NEST_KIND_MASK: u32 = 0x3 << NEST_KIND_SHIFT;
/// Live tail-frame flag: the chain's returning jump target was
/// folded into this frame at the depth cap (see `on_entry`), its
/// slot stored in the slot field (see [`NEST_CREDIT_SHIFT`]). The
/// frame's match identity is then `(target slot, ret_sp)`: only
/// that target's return runs the cascade from this frame. Only
/// live frames carry it (drained entries are built without it).
pub const NEST_FOLDED: u32 = 1 << 22;

/// The returning slot whose exact return consumes an entry stored
/// with `flags` at `slot`: a folded tail frame's target slot, else
/// the entry's own slot. Together with the entry's `ret_sp` it is
/// the entry's match identity.
#[inline(always)]
pub fn nest_match_slot(flags: u32, slot: u32) -> u32 {
    if flags & (NEST_TAIL | NEST_DRAINED | NEST_FOLDED) == NEST_TAIL | NEST_FOLDED {
        (flags >> NEST_CREDIT_SHIFT) & NEST_SLOT_FIELD
    } else {
        slot
    }
}

/// Unpopped suppressed-or-overflow entries that trip the
/// stuck-frame breaker. Suppressed and depth-overflow entries feed
/// the tally; every return discharges one (a suppressed pop, a
/// cascade discard, or an unmatched return for an overflow entry
/// that never pushed). Balanced traffic oscillates near zero no
/// matter how many sequential internal calls it holds; only entries
/// that never pop can pile to the trip. The tally lives and dies
/// with the row: the BPF side deletes the row at depth zero, so only
/// unpopped entries within one live row can pile. Past the trip the
/// row drains and entries count legacy with untracked evidence:
/// bounded pre-fix behavior, never silent suppression.
pub const NEST_UNSETTLED_TRIP: u32 = 256;

/// One thread's tracked nesting state (one NEST map value).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestState {
    /// Live frames in `frames[..depth]`; always `<= NEST_DEPTH`.
    pub depth: u32,
    /// Suppressed-or-overflow entries not yet discharged by a
    /// return (saturating); trips the stuck-frame breaker at
    /// [`NEST_UNSETTLED_TRIP`].
    pub unsettled: u32,
    pub frames: [NestFrame; NEST_DEPTH],
}

impl Default for NestState {
    fn default() -> Self {
        Self {
            depth: 0,
            unsettled: 0,
            frames: [NestFrame::default(); NEST_DEPTH],
        }
    }
}

/// What a nesting-checked entry does with its call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestEntryVerdict {
    /// An outermost call, or nested under different objects only:
    /// count it (push a counted frame).
    Count,
    /// Nested under a same-object in-flight call: suppress it as
    /// internal (push a suppressed frame; no `STATS`, no `START`).
    Suppress,
    /// The thread stack is full: count it normally without pushing,
    /// and name it untracked in the kernel evidence.
    Untracked,
    /// The stuck-frame breaker tripped: too many suppressed or
    /// overflow entries with no discharging return, so frames are
    /// sticking (an unmarked tail-jump wrapper, or pathological
    /// 256-deep nesting). The caller drains the row, counts this
    /// entry normally, and names it untracked.
    Tripped,
}

/// Whether an entry with `verdict` at a slot whose `SLOT_OBJECT`
/// cell is `object_cell` opens a `START`. A tail-marked entry the
/// tracker does not hold (depth overflow or a breaker trip) never
/// returns and no frame can complete it, so its `START` could only
/// orphan — and an orphan `START` is what a later credit at the
/// same slot would consume (`START` carries no invocation
/// identity). The caller counts the entry (`STATS`, untracked
/// evidence) and opens no `START`: a counted gap, never a wrong
/// pairing. Suppressed entries open none either (they leave first).
#[inline(always)]
pub fn nest_entry_keeps_start(verdict: NestEntryVerdict, object_cell: u32) -> bool {
    match verdict {
        NestEntryVerdict::Count => true,
        NestEntryVerdict::Suppress => false,
        NestEntryVerdict::Untracked | NestEntryVerdict::Tripped => {
            object_cell & SLOT_OBJECT_TAIL == 0
        }
    }
}

#[macro_use]
mod cascade_steps;
mod return_path;

/// [`NestState::on_return`] for the BPF return roots, writing the
/// verdict through `out` (laid out exactly as the compiler's
/// aggregate return: tag word, then the credit word at `+4`).
///
/// Never inlined, in every object alike: inlined into the main
/// object's `p11_return` root, the identity-keyed return (the dead
/// pass and the exact `ret_sp` compares) spilled that root's frame
/// past the 512-byte `p11_return` chain floor
/// (`object_producer_compiled_frames_are_bounded`). An explicit
/// out-param, not a returned aggregate, so the BPF function ABI
/// gains no aggregate return
/// (`object_producer_compiled_function_abis_fit_five_registers`);
/// the entry/return audit classifies the credit word through the
/// out-param slot (`_nest_sret_payload_slots`: the target name ends
/// in `on_return` and `r1` is the caller's stack slot).
#[inline(never)]
pub fn nest_on_return(out: &mut NestReturnVerdict, state: &mut NestState, slot: u32, ret_sp: u32) {
    *out = state.on_return(slot, ret_sp);
}

/// What a nesting-checked return does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestReturnVerdict {
    /// No matching frame (missed entry, attach gap, untracked entry,
    /// or a return the entry never pushed for): run the legacy path
    /// with the context slot, untouched.
    Legacy,
    /// A suppressed frame popped with no tail cascade behind it: the
    /// return leaves silently.
    Silent,
    /// A counted frame completed: run the legacy return path crediting
    /// this slot. Usually the returning slot itself; after a
    /// tail-jump cascade it is the app-called wrapper the jump chain
    /// never returned to.
    Complete(u32),
}

impl NestState {
    /// True when no frame is tracked (the BPF side deletes the row).
    pub fn is_empty(&self) -> bool {
        self.depth == 0
    }

    /// Test-only read of the unpopped tally (exact-discharge pins).
    #[cfg(test)]
    fn unsettled_now(&self) -> u32 {
        self.tally()
    }

    /// The unpopped tally (values stay below
    /// [`NEST_UNSETTLED_TRIP`] between drains).
    #[inline(always)]
    fn tally(&self) -> u32 {
        self.unsettled
    }

    #[inline(always)]
    fn tally_add(&mut self) {
        // Pre-checked below the trip at every call site.
        self.unsettled += 1;
    }

    #[inline(always)]
    fn tally_sub(&mut self, n: u32) {
        self.unsettled = self.unsettled.saturating_sub(n);
    }

    /// Register one skip (see [`NEST_SKIP_ONE`]) for an invocation
    /// at `(slot, ret_sp)` that cannot push its own frame, when the
    /// top entry's match identity is exactly its return's: that
    /// return would otherwise consume the entry of an older
    /// invocation of the same frame. Past the skip capacity the
    /// entry is poisoned instead (no return consumes it). Entries
    /// below the top need nothing: they are consumed only once they
    /// are the top again, after this invocation (newer, the same
    /// frame or deeper) has returned.
    #[inline(always)]
    fn skip_top(&mut self, slot: u32, ret_sp: u32) {
        let depth = self.depth;
        if depth == 0 || depth as usize > NEST_DEPTH {
            return;
        }
        // Masked like `on_return`'s `top` (volatile roundtrip).
        let tmp = depth.wrapping_sub(1);
        let unmasked = unsafe { core::ptr::read_volatile(&tmp) };
        let top = (unmasked & (NEST_DEPTH as u32 - 1)) as usize;
        // SAFETY: `top` is masked to [0, 7].
        let flags = unsafe { self.frames.get_unchecked(top).flags };
        let top_slot = unsafe { self.frames.get_unchecked(top).slot };
        let top_sp = unsafe { self.frames.get_unchecked(top).ret_sp };
        if flags & NEST_POISONED != 0
            || top_sp != ret_sp
            || nest_match_slot(flags, top_slot) != slot
        {
            return;
        }
        // SAFETY: as above.
        let cell = unsafe { self.frames.get_unchecked_mut(top) };
        cell.flags = if flags & NEST_SKIP_MASK == NEST_SKIP_MASK {
            flags | NEST_POISONED
        } else {
            flags + NEST_SKIP_ONE
        };
    }

    /// Decide one entry at `slot` for the slot's `SLOT_OBJECT` cell
    /// `object_cell` (the dense object id in the low 31 bits and
    /// [`SLOT_OBJECT_TAIL`] when userspace verified the slot never
    /// executes a return), where `inner_kind` is the entry's
    /// length-descriptor kind (`0` none, `1` SCELL, `2` VSCALAR) and
    /// `ret_sp` the invocation identity ([`nest_ret_sp`]) stored on
    /// the pushed frame. An unknown object never nests: it
    /// counts without pushing, so unknown slots cannot suppress each
    /// other and stay exactly legacy. Suppressed and depth-overflow
    /// entries feed the unpopped tally; counted entries leave it
    /// alone. Suppression is unconditional: any live same-object
    /// frame folds the entry once at its outer call, whatever the
    /// kinds. A cross-kind length exception once counted such an
    /// inner as its own row (preserving a sized row under a
    /// kindless outer, e.g. Firefox NSS `C_VerifySignature*` over
    /// `NSC_Verify*`), but it could not be made exact — it
    /// double-counted the application call in totals, fired in
    /// modes with no length channel, and stranded tail-marked
    /// outers — so it was removed in favor of exact count-once.
    /// The entry's kind still rides the frame as evidence
    /// (callers pass the effective kind: `0` when the entry
    /// carries no length evidence). It reaches the counted outer
    /// frame at return time, not here: a suppressed pop relays its
    /// kind to the kindless same-object frame directly below
    /// (first nonzero kind wins), cascade discards relay onward,
    /// so by the outer's completion its frame carries the nested
    /// length kind as typed evidence. A foreign-object frame
    /// interposed between the counted ancestor and the suppressed
    /// inner breaks the relay (the kind drops with the inner frame
    /// at its pop),
    /// and a breaker drain drops the counted frame and its relayed
    /// kind with it (completion records carry no kind). No
    /// production reader consumes the frame kind: the sized
    /// completion of a kindless relay outer travels through the
    /// journal length relay instead (the suppressed inner's
    /// V-snapshot fills the outer's evidence row, keyed by
    /// [`NestState::fold_target`]), never through a second counted
    /// call. Merging at entry instead would need a
    /// symbolic ancestor index whose verifier states blow the
    /// entry budgets. The ancestor's kind never decides counting
    /// either.
    pub fn on_entry(
        &mut self,
        slot: u32,
        object_cell: u32,
        inner_kind: u8,
        ret_sp: u32,
    ) -> NestEntryVerdict {
        let object = object_cell & SLOT_OBJECT_ID_MASK;
        let is_tail = object_cell & SLOT_OBJECT_TAIL != 0;
        if object == SLOT_OBJECT_UNKNOWN {
            return NestEntryVerdict::Count;
        }
        // Dead entries first: every tracked entry strictly deeper
        // than this entry's frame belongs to an ended invocation
        // (see `nest_dead_step`). Discarding them here keeps them
        // from suppressing this call and from being consumed by a
        // later invocation that reuses their frame, and keeps the
        // row ordered for the skip check below.
        const _: () = assert!(NEST_DEPTH == 8);
        'dead: {
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
            nest_dead_step!(self, ret_sp, 'dead);
        }
        // ONE load of the depth: the verifier bounds only the
        // register it sees tested, so every check and every index
        // below reads this local — never the map row twice (a
        // second load is a fresh unbounded scalar and refuses the
        // program at frames[]).
        let depth = self.depth as usize;
        if depth >= NEST_DEPTH {
            // The returning jump target of the top tail frame (same
            // object, same physical frame: a tail jump reuses its
            // wrapper's frame) folds into that frame instead of
            // going untracked: the frame stores the target's slot,
            // and the target's return — matched exactly on
            // `(target slot, ret_sp)` — runs the cascade from the
            // frame (see `on_return`). Otherwise the wrapper's
            // `START` could never complete and would orphan. It is
            // internal like any suppressed entry: it feeds the tally
            // its return discharges and relays its kind to the frame
            // (the pop-time relay it would have made). A tail link
            // never returns: it folds without touching the frame.
            // One returning target per frame: a second one at the
            // same frame (a sibling call, or a later call reusing an
            // abandoned chain's frame) goes untracked below, with a
            // skip when it shares the stored target slot.
            // SAFETY: constant in-bounds index.
            let top_flags = unsafe { self.frames.get_unchecked(NEST_DEPTH - 1).flags };
            let top_sp = unsafe { self.frames.get_unchecked(NEST_DEPTH - 1).ret_sp };
            let top_object = unsafe { self.frames.get_unchecked(NEST_DEPTH - 1).object };
            if top_flags & (NEST_TAIL | NEST_DRAINED | NEST_POISONED) == NEST_TAIL
                && top_sp == ret_sp
                && top_object == object
            {
                if is_tail {
                    return NestEntryVerdict::Suppress;
                }
                if top_flags & NEST_FOLDED == 0 {
                    let mut folded = top_flags | NEST_FOLDED | (slot << NEST_CREDIT_SHIFT);
                    if top_flags & NEST_KIND_MASK == 0 {
                        folded |= ((inner_kind as u32) & 0x3) << NEST_KIND_SHIFT;
                    }
                    self.tally_add();
                    // SAFETY: constant in-bounds index.
                    unsafe { self.frames.get_unchecked_mut(NEST_DEPTH - 1) }.flags = folded;
                    return NestEntryVerdict::Suppress;
                }
            }
            // A tail-marked entry never returns: it cannot feed the
            // tally (no return would discharge it) or owe a skip.
            // The caller keeps no `START` for it (see
            // `nest_entry_keeps_start`).
            if is_tail {
                return NestEntryVerdict::Untracked;
            }
            // The tracker is full: this entry cannot push, so it can
            // never pop either — it feeds the unpopped tally like a
            // suppressed entry (its Legacy return drains it back), and
            // trips the breaker the same way. Without this the depth
            // cap would bound the tally at 7 and the breaker could
            // never trip (balanced returns drain everything below).
            if self.tally().saturating_add(1) >= NEST_UNSETTLED_TRIP {
                return NestEntryVerdict::Tripped;
            }
            // Identity collision with the tracked top entry: this
            // untracked invocation shares the top's frame and match
            // slot (a sibling call, or a call reusing an abandoned
            // frame), so its return — which comes first — would
            // consume the top entry. Register a skip (see
            // `NEST_SKIP_ONE`); its return lands legacy. A deeper
            // overflow invocation never collides: its return
            // observes a smaller stack pointer.
            self.skip_top(slot, ret_sp);
            self.tally_add();
            return NestEntryVerdict::Untracked;
        }
        // Unrolled const-index if-chain: no loop, one accumulating
        // flag, direct field reads. A rolled loop loses the index
        // range to widening in the counter-object checker and the
        // BPF backend does not unroll it; materializing bools
        // (`u32::from` bit-chains) lowers to ~20 branches at dev opt
        // level and explodes verifier states instead. Constant
        // in-bounds indices emit no bounds check and no panic call.
        // The unrolled width is the depth by construction: changing
        // one without the other fails to compile.
        const _: () = assert!(NEST_DEPTH == 8);
        let mut nested = false;
        if !nested && depth > 0 && self.frames[0].object == object {
            nested = true;
        }
        if !nested && depth > 1 && self.frames[1].object == object {
            nested = true;
        }
        if !nested && depth > 2 && self.frames[2].object == object {
            nested = true;
        }
        if !nested && depth > 3 && self.frames[3].object == object {
            nested = true;
        }
        if !nested && depth > 4 && self.frames[4].object == object {
            nested = true;
        }
        if !nested && depth > 5 && self.frames[5].object == object {
            nested = true;
        }
        if !nested && depth > 6 && self.frames[6].object == object {
            nested = true;
        }
        if !nested && depth > 7 && self.frames[7].object == object {
            nested = true;
        }
        if !nested {
            // Unchecked, never `[]` or `.get_mut()`: `[]` can emit a
            // `panic_bounds_check` call that breaks the BPF link, and
            // the `.get_mut()` `None` arm is a dead branch the
            // verifier still explores. `depth < NEST_DEPTH` is
            // checked above, so this is in bounds.
            // SAFETY: `depth` was just checked `< NEST_DEPTH`.
            let cell = unsafe { self.frames.get_unchecked_mut(depth) };
            *cell = NestFrame {
                slot,
                object,
                flags: u32::from(is_tail) * NEST_TAIL
                    + (((inner_kind as u32) & 0x3) << NEST_KIND_SHIFT),
                ret_sp,
            };
            self.depth = depth as u32 + 1;
            // Counted entries leave the tally alone: only suppressed
            // and overflow entries accumulate, and their own returns
            // drain them. In particular no reset: a counted entry
            // between stuck entries must not erase the stuck signal.
            return NestEntryVerdict::Count;
        }
        // Unpopped suppressed-or-overflow entries at the trip mean
        // frames are sticking (an unmarked tail-jump wrapper, or
        // pathological 256-deep nesting): past the trip the caller
        // drains the row and counts legacy with untracked evidence
        // instead of suppressing silently forever. This check is
        // reachable below the depth cap: counted completions
        // discharge nothing, so counted traffic unwinding beneath
        // overflow residue leaves the tally high while the depth
        // drops, and the next suppressed push trips here (see
        // `suppressed_path_trip_fires_at_256_under_unwound_counted_frames`).
        // Without it the trip would slip by up to the remaining
        // depth (at most 8 entries) to the overflow path — still the
        // safe direction, but no longer exact at 256.
        //
        // The jump target of the top tail frame never trips: it is
        // the chain's single return, so tripping here would drop the
        // pending wrapper with its `START` still owed. The next
        // entry trips instead (one entry later).
        let below = depth.wrapping_sub(1) & (NEST_DEPTH - 1);
        // SAFETY: masked to [0, 7]; `depth > 0` is checked before
        // the read is used.
        let top_flags = unsafe { self.frames.get_unchecked(below).flags };
        let top_sp = unsafe { self.frames.get_unchecked(below).ret_sp };
        let top_object = unsafe { self.frames.get_unchecked(below).object };
        let jump_target = depth > 0
            && top_flags & (NEST_TAIL | NEST_DRAINED) == NEST_TAIL
            && top_sp == ret_sp
            && top_object == object;
        if !jump_target && self.tally().saturating_add(1) >= NEST_UNSETTLED_TRIP {
            return NestEntryVerdict::Tripped;
        }
        // No kind merge at entry: the pop-time relay in
        // `on_return` carries this frame's kind down the
        // same-object chain (see the doc above for why a symbolic
        // ancestor index here is not an option).
        // SAFETY: `depth` was checked `< NEST_DEPTH` above; see
        // the counted push for why this is unchecked, not `[]`.
        let cell = unsafe { self.frames.get_unchecked_mut(depth) };
        *cell = NestFrame {
            slot,
            object,
            flags: NEST_SUPPRESSED
                + u32::from(is_tail) * NEST_TAIL
                + (((inner_kind as u32) & 0x3) << NEST_KIND_SHIFT),
            ret_sp,
        };
        self.depth = depth as u32 + 1;
        self.tally_add();
        NestEntryVerdict::Suppress
    }

    /// Drain the row after a breaker trip: the live prefix compacts
    /// to drained entries (see [`NEST_DRAINED`]) and the unpopped
    /// tally resets. A counted tail frame followed (through
    /// same-object suppressed tail links, which never return) by a
    /// suppressed same-object frame that does return becomes a
    /// completion record keyed on that first returning frame — the
    /// return whose cascade would have credited the wrapper. Every
    /// other suppressed returning frame becomes a silencer.
    /// Already-retained entries pass through, so a second trip does
    /// not drop a completion still owed. Counted non-tail frames
    /// drop: their returns run the legacy path against their own
    /// `START`. Tail links that never return drop.
    ///
    /// Invariant: a drained entry is consumed only by the return
    /// whose `(slot, ret_sp)` equals the invocation it was keyed on,
    /// after every skip registered against that identity (see
    /// `on_return`). An invocation sharing the identity — a
    /// recursive duplicate or sibling at the same frame, the tripped
    /// entry (registered here, `ret_sp` and `slot` are its own), a
    /// depth-overflow invocation, a later call reusing an abandoned
    /// frame — either pushed its own frame above the entry or holds
    /// a skip on it, so none can consume a record and credit the
    /// wrapper with the wrong return, and no pre-trip suppressed
    /// invocation reaches the legacy path, where it would consume
    /// another invocation's same-slot `START`. Converted entries
    /// carry their frame's skips and poison (same identity). A
    /// drained entry whose invocation ends without its return firing
    /// is discarded at the next shallower entry or return (a record's
    /// wrapper then orphans, disclosed at the seal). Drained entries
    /// carry object zero, so nothing suppresses under them: the
    /// breaker still ends silent suppression under stuck frames.
    /// A live tail frame on top whose chain's returning target was
    /// folded into it (see `on_entry`) is kept as an exact entry
    /// keyed on that target's `(slot, ret_sp)`: a record crediting
    /// the pending wrapper, else a silencer — so a drain never
    /// orphans a tracked wrapper's `START` whose return is still
    /// coming, and the folded target never reaches the legacy path.
    /// Orphan `START`s are what a later credit at the same slot
    /// could consume (`START` carries no identity), so the tracker
    /// never makes one except the wrong-object residual and ended
    /// (abandoned) invocations.
    /// Never inlined: `nest_entry`'s frame already holds the
    /// fresh-row image (the whole value `NEST.insert` copies) plus
    /// the values live across its map helpers, and the inlined
    /// drain's spills pushed the journal entry chain past the
    /// 512-byte stack floor
    /// (`object_producer_compiled_journal_frames_are_bounded`);
    /// inlined into `on_entry` instead it grows that frame a level.
    /// Outlined in every object alike (never inlined in one and not
    /// another, which would make its derived owner summary diverge
    /// per object), it is a sibling call of `on_entry` with its own
    /// small frame and is onboarded in the entry audit's callee
    /// tables (`check-entry-object.py`) as a leaf that writes only
    /// through its row pointer.
    // Pending-state assignments from the last step (and steps whose
    // emit overwrites them) are legitimately unread; the remaining
    // assignments are the pass state itself.
    /// The tripping entry's skip is filed by [`Self::drain_tripped`],
    /// outside this frame: holding its identity here as well spilled
    /// it across the whole compaction and pushed the journal entry
    /// chain past the floor.
    #[allow(unused_assignments)]
    #[inline(never)]
    pub fn drain(&mut self) {
        // Unrolled compaction (see the entry scan): at most the
        // live prefix, each step emitting at most one entry.
        // Eight steps cover any live prefix exactly when the
        // depth is eight; anything else fails to compile.
        const _: () = assert!(NEST_DEPTH == 8);
        // The pending wrapper is one register, `object << 32 | slot`,
        // valid exactly when its object half is nonzero (live frames
        // never carry `SLOT_OBJECT_UNKNOWN`): no separate flag, and
        // one register fewer than a split pair across the pass.
        let mut w: usize = 0;
        let mut pend: u64 = SLOT_OBJECT_UNKNOWN as u64;
        nest_drain_step!(self, w, 0, pend);
        nest_drain_step!(self, w, 1, pend);
        nest_drain_step!(self, w, 2, pend);
        nest_drain_step!(self, w, 3, pend);
        nest_drain_step!(self, w, 4, pend);
        nest_drain_step!(self, w, 5, pend);
        nest_drain_step!(self, w, 6, pend);
        nest_drain_step!(self, w, 7, pend);
        // A live tail frame on top whose chain's returning target
        // was folded into it (see `on_entry`): that target is a live
        // suppressed invocation whose return observes the frame.
        // Keep it keyed on the target's exact identity: a record
        // crediting the pending wrapper, or a silencer when no
        // counted wrapper of its object heads the chain, with the
        // frame's skips and poison. A tail frame is never emitted, so
        // when it is the last live frame every emit landed below it
        // (`w < live`) and its storage is still the frame read here.
        let live = self.depth.min(NEST_DEPTH as u32);
        let last = live.wrapping_sub(1) & (NEST_DEPTH as u32 - 1);
        // SAFETY: masked to [0, 7]; `live > 0` is checked below.
        let last_flags = unsafe { self.frames.get_unchecked(last as usize).flags };
        let last_sp = unsafe { self.frames.get_unchecked(last as usize).ret_sp };
        if live > 0
            && last_flags & (NEST_TAIL | NEST_DRAINED | NEST_FOLDED) == NEST_TAIL | NEST_FOLDED
        {
            let carried = last_flags & (NEST_SKIP_MASK | NEST_POISONED);
            let kept = if pend >> 32 != SLOT_OBJECT_UNKNOWN as u64 {
                NEST_DRAINED | ((pend as u32) << NEST_CREDIT_SHIFT) | carried
            } else {
                NEST_DRAINED | NEST_SILENT | carried
            };
            nest_drain_emit!(
                self,
                w,
                NestFrame {
                    slot: nest_match_slot(last_flags, 0),
                    object: 0,
                    flags: kept,
                    ret_sp: last_sp,
                }
            );
        }
        self.depth = w as u32;
        self.unsettled = 0;
    }

    /// Drain on a trip ([`NestEntryVerdict::Tripped`]) by the entry
    /// at `(slot, ret_sp)`. That entry pushes nothing: if the drained
    /// row's new top carries its identity, its return must not
    /// consume that entry (see `skip_top`). Its own dead-entry pass
    /// already ran (`on_entry`), so every entry left is at its frame
    /// or shallower.
    #[inline(always)]
    pub fn drain_tripped(&mut self, slot: u32, ret_sp: u32) {
        self.drain();
        self.skip_top(slot, ret_sp);
    }

    /// The probed slot of the counted ancestor a suppressed entry at
    /// `object_cell` folded into: the first live frame of the same
    /// object from the bottom, the call that carries the count (a
    /// same-object frame is suppressed only above one). Read right
    /// after [`NestState::on_entry`] returned `Suppress`; the length
    /// relay keys the counted outer's evidence row by it.
    /// [`NEST_NO_TARGET`] when no live frame matches; the first
    /// same-object frame from the bottom wins, even over the top
    /// wrapper. Unrolled like the `on_entry` scan.
    #[inline(always)]
    pub fn fold_target(&self, object_cell: u32) -> u32 {
        let object = object_cell & SLOT_OBJECT_ID_MASK;
        if object == SLOT_OBJECT_UNKNOWN {
            return NEST_NO_TARGET;
        }
        let depth = self.depth as usize;
        const _: () = assert!(NEST_DEPTH == 8);
        if depth > 0 && self.frames[0].object == object {
            return self.frames[0].slot;
        }
        if depth > 1 && self.frames[1].object == object {
            return self.frames[1].slot;
        }
        if depth > 2 && self.frames[2].object == object {
            return self.frames[2].slot;
        }
        if depth > 3 && self.frames[3].object == object {
            return self.frames[3].slot;
        }
        if depth > 4 && self.frames[4].object == object {
            return self.frames[4].slot;
        }
        if depth > 5 && self.frames[5].object == object {
            return self.frames[5].slot;
        }
        if depth > 6 && self.frames[6].object == object {
            return self.frames[6].slot;
        }
        if depth > 7 && self.frames[7].object == object {
            return self.frames[7].slot;
        }
        NEST_NO_TARGET
    }
}

/// [`NestState::fold_target`] found no counted same-object frame.
pub const NEST_NO_TARGET: u32 = u32::MAX;

#[cfg(test)]
mod tests;
