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

/// One tail-cascade pop step, expanded inline (see `on_return`):
/// the cascade is unrolled, not looped, for the same reason as the
/// entry scan — a rolled loop over the frames loses the index range
/// the checkers must see. Each step keeps three u32 locals and reads
/// frame fields directly (no frame copies): the 6.6 kernel floors
/// the combined stack at 512 bytes. The cascade has ONE exit: steps
/// `break` out of the caller's `$lbl` block instead of returning, so
/// the backend merges no nine-way verdict epilogue (the merged tail
/// carries its `Complete` payload on the stack — the exact 8-byte
/// overage — because no register is free at every exit). Discards
/// accumulate in the caller's `$discarded` counter, a counted link
/// banks its slot in `$credit`, and the single post-cascade exit
/// settles the tally once and builds the one verdict. `$credit`
/// reads `u32::MAX` unless a counted link completed: stored frame
/// slots pass the entry-side `slot >= MAX_SLOTS` guard, so the
/// sentinel is uninhabited.
macro_rules! nest_cascade_step {
    ($state:expr, $discarded:expr, $credit:expr, $obj:expr, $lbl:lifetime) => {{
        let depth = $state.depth;
        if depth == 0 || depth as usize > NEST_DEPTH {
            break $lbl;
        }
        // Masked exactly like `on_return`'s `top`: `below` is in
        // [0, 7] by construction, and the mask is the identity on
        // live paths. The volatile roundtrip keeps LLVM from
        // deleting the mask (see above).
        let tmp = depth.wrapping_sub(1);
        let unmasked = unsafe { core::ptr::read_volatile(&tmp) };
        let below = unmasked & (NEST_DEPTH as u32 - 1);
        // SAFETY: `below` is masked to [0, 7]. Unchecked, never
        // `[]`: see the entry pushes.
        let flags = unsafe { $state.frames.get_unchecked(below as usize).flags };
        if flags & NEST_TAIL == 0 {
            break $lbl;
        }
        if flags & NEST_SUPPRESSED == 0 {
            // SAFETY: same bounds as the flags read above.
            let slot = unsafe { $state.frames.get_unchecked(below as usize).slot };
            // SAFETY: same bounds as the flags read above.
            let object = unsafe { $state.frames.get_unchecked(below as usize).object };
            // One object rule, shared with the drain: a wrapper
            // completes only on a same-object return. A foreign
            // counted tail below stays live (its completion is
            // still owed by its own object's return) instead of
            // being credited with this return's verdict.
            if object != $obj {
                break $lbl;
            }
            $state.depth = below;
            // A counted link completed: its entry never fed the
            // tally, so this pop discharges nothing — bank its slot
            // for the single exit below.
            $credit = slot;
            break $lbl;
        }
        // Kind relay on discard: this link never returns, so its
        // length kind (its own, or one relayed from a popped inner
        // above it) hands to the kindless same-object frame below
        // before the discard, or the cascade would strand it.
        let discarded_kind = flags & NEST_KIND_MASK;
        if discarded_kind != 0 && below > 0 {
            // SAFETY: same bounds as the flags read above.
            let discarded_object = unsafe { $state.frames.get_unchecked(below as usize).object };
            // Masked, never bare `below - 1` (see the kind relay in
            // `on_return`): `(below + 7) & 7` is `below - 1` here.
            let under_index = (below + NEST_DEPTH as u32 - 1) & (NEST_DEPTH as u32 - 1);
            // SAFETY: `under_index` is masked to [0, 7].
            let under = unsafe { $state.frames.get_unchecked_mut(under_index as usize) };
            if under.object == discarded_object && under.flags & NEST_KIND_MASK == 0 {
                under.flags |= discarded_kind;
            }
        }
        $state.depth = below;
        // A suppressed tail link discarded: count its entry for the
        // single discharge at the exit, or every tail call would
        // leave residue and sequential tail traffic would trip.
        $discarded += 1;
    }};
}

/// One drain-record emit at compaction position `$w`, expanded
/// inline (see `nest_drain_compact_step`).
macro_rules! nest_drain_emit {
    ($state:expr, $w:expr, $frame:expr) => {{
        // SAFETY: `$w` counts emits sourced from frames already
        // read, so `$w <= $i < 8` at every step (see the drain-step
        // safety note); the mask is the identity. The volatile
        // roundtrip keeps LLVM from deleting the mask the checkers
        // must see (see the cascade).
        let wtmp = $w;
        let wunmasked = unsafe { core::ptr::read_volatile(&wtmp) };
        let wpos = wunmasked & (NEST_DEPTH - 1);
        let cell = unsafe { $state.frames.get_unchecked_mut(wpos) };
        *cell = $frame;
        $w += 1;
    }};
}

/// One drain step for live index `$i`, expanded inline (see
/// `drain`): unrolled like the cascade, for the same checker
/// reasons. Left-to-right pending-trigger pass. A counted tail
/// frame parks as the pending credit; suppressed tail links of the
/// same object keep it pending (they never return: their chain's
/// single return is the target's). Every suppressed non-tail frame
/// still returns, so it keeps an exact drained entry carrying its
/// own `(slot, ret_sp)`: the first one of the pending wrapper's
/// object becomes the wrapper's completion record (its return is
/// the one the pre-trip cascade would have credited), any other
/// becomes a silencer. Retained drained entries pass through
/// unchanged. Counted non-tail frames drop: their returns run the
/// legacy path, which pairs with their own `START`, and owe a skip
/// to a retained same-identity entry just below them. A live tail
/// frame left on top with its chain's returning target folded into
/// it (see `on_entry`) is kept by `drain` as an exact entry keyed on
/// that target's `(slot, ret_sp)`. Any other pending wrapper (cut off by a
/// foreign-object or counted frame, or whose target never folded)
/// drops (the documented wrong-object residual: its `START`
/// orphans, disclosed at the seal). No entry is ever selected among
/// candidates by slot: identity is the exact return stack pointer,
/// so duplicates, the tripped entry and depth-overflow invocations
/// at the same slot can never consume another invocation's entry.
/// In-place safe: each emit is sourced from a distinct frame
/// already read, so `$w <= $i` at every step and no unread frame
/// is overwritten.
macro_rules! nest_drain_step {
    ($state:expr, $w:expr, $i:expr, $pend:expr) => {{
        // The live bound is re-read from the row, not held in a
        // register: `$i` is a constant below `NEST_DEPTH`, so the
        // guard is exactly `$i < min(depth, NEST_DEPTH)`.
        if ($i as u32) < $state.depth {
            // SAFETY: constant index below `NEST_DEPTH`.
            // Only the needed fields are read.
            let flags = unsafe { $state.frames.get_unchecked($i).flags };
            let slot = unsafe { $state.frames.get_unchecked($i).slot };
            let object = unsafe { $state.frames.get_unchecked($i).object };
            let ret_sp = unsafe { $state.frames.get_unchecked($i).ret_sp };
            if flags & NEST_DRAINED != 0 {
                $pend = 0;
                nest_drain_emit!(
                    $state,
                    $w,
                    NestFrame {
                        slot,
                        object: 0,
                        flags,
                        ret_sp,
                    }
                );
            } else if flags & (NEST_SUPPRESSED | NEST_TAIL) == NEST_TAIL {
                $pend = ((object as u64) << 32) | slot as u64;
            } else if flags & (NEST_SUPPRESSED | NEST_TAIL) == NEST_SUPPRESSED {
                // `object` is never `SLOT_OBJECT_UNKNOWN` on a live
                // frame (unknown entries never push), so an equal
                // nonzero pending object is exactly "a wrapper pends".
                // Pending skips and poison keep their meaning on the
                // drained entry: it keeps this frame's exact identity.
                let carried = flags & (NEST_SKIP_MASK | NEST_POISONED);
                let kept = if object as u64 == $pend >> 32 {
                    NEST_DRAINED | (($pend as u32) << NEST_CREDIT_SHIFT) | carried
                } else {
                    NEST_DRAINED | NEST_SILENT | carried
                };
                nest_drain_emit!(
                    $state,
                    $w,
                    NestFrame {
                        slot,
                        object: 0,
                        flags: kept,
                        ret_sp,
                    }
                );
                $pend = 0;
            } else if flags & (NEST_SUPPRESSED | NEST_TAIL) == (NEST_SUPPRESSED | NEST_TAIL) {
                if object as u64 != $pend >> 32 {
                    $pend = 0;
                }
            } else {
                $pend = 0;
                // A counted non-tail frame drops, but its invocation
                // still returns (legacy, against its own `START`). It
                // shielded any retained entry of an older invocation
                // of the same frame just below it; that return, and
                // the returns its own skips stand for, must not
                // consume that entry now: carry them over as skips.
                if $w > 0 {
                    // Masked like the emit (`(w + 7) & 7` is `w - 1`
                    // here), with the volatile roundtrip.
                    let btmp = $w + NEST_DEPTH - 1;
                    let bunmasked = unsafe { core::ptr::read_volatile(&btmp) };
                    let bpos = bunmasked & (NEST_DEPTH - 1);
                    // SAFETY: `bpos` is masked to [0, 7].
                    let below = unsafe { $state.frames.get_unchecked_mut(bpos) };
                    if below.flags & NEST_POISONED == 0
                        && below.ret_sp == ret_sp
                        && nest_match_slot(below.flags, below.slot) == slot
                    {
                        let owed = 1 + (flags >> NEST_SKIP_SHIFT);
                        below.flags = if (below.flags >> NEST_SKIP_SHIFT) + owed
                            > NEST_SKIP_MASK >> NEST_SKIP_SHIFT
                        {
                            below.flags | NEST_POISONED
                        } else {
                            below.flags + (owed << NEST_SKIP_SHIFT)
                        };
                    }
                }
            }
        }
    }};
}

/// One dead-entry discard step at the top of the row, expanded
/// inline (see `on_entry` and `on_return`): any entry — live frame
/// or drained — whose frame lies strictly deeper than an observed
/// entry's or return's stack pointer belongs to an invocation that
/// has already ended without its return firing (an abandoned frame,
/// or a tail link whose chain returned), so it is discarded, never
/// credited: a counted frame or record discarded here orphans its
/// `START`, which belongs to that ended invocation (disclosed at
/// the seal). Its skips die with it (their invocations shared its
/// frame). The row is ordered (every push follows this discard, so
/// stack pointers never decrease from the top down), so stopping
/// at the first entry that is not deeper leaves no dead entry.
macro_rules! nest_dead_step {
    ($state:expr, $ret_sp:expr, $lbl:lifetime) => {{
        let depth = $state.depth;
        if depth == 0 || depth as usize > NEST_DEPTH {
            break $lbl;
        }
        // Masked exactly like the cascade's `below` (volatile
        // roundtrip): without it LLVM derives every step's index
        // from the first depth load (`(depth & 7) ^ 4` and the
        // like), which the counter-object checker cannot bound.
        let tmp = depth.wrapping_sub(1);
        let unmasked = unsafe { core::ptr::read_volatile(&tmp) };
        let top = unmasked & (NEST_DEPTH as u32 - 1);
        // SAFETY: `top` is masked to [0, 7].
        let frame_sp = unsafe { $state.frames.get_unchecked(top as usize).ret_sp };
        if !nest_sp_deeper(frame_sp, $ret_sp) {
            break $lbl;
        }
        $state.depth = top;
    }};
}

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

    /// Pop a return at `slot` observing stack pointer `ret_sp` (the
    /// invocation identity, see [`NestFrame::ret_sp`]). Dead entries
    /// on top (deeper than this return) are discarded first. The top
    /// entry is consumed only by the return whose `(slot, ret_sp)`
    /// equals its match identity (see [`nest_match_slot`]) and only
    /// after its pending skips (see [`NEST_SKIP_ONE`]): each skip
    /// lands one same-identity return legacy without popping. Any
    /// other return — a recursive duplicate, the tripped entry, a
    /// depth-overflow invocation, an unknown-object call — runs the
    /// legacy path and leaves the row in place. A drained record
    /// completes its banked wrapper, a silencer leaves silently. A
    /// counted top completes at its own slot. A suppressed top
    /// leaves silently — and then the tail-jump cascade runs: every
    /// tail-marked frame above the live prefix headed a jump that
    /// never returns, so suppressed tail links discard and the first
    /// counted tail link completes here, credited with this return.
    /// A folded tail top runs the same cascade from itself for its
    /// stored target's return. Every suppressed pop, silencer pop,
    /// cascade discard, skip, and unmatched return discharges one
    /// unpopped tally entry; counted completions discharge nothing.
    /// Residual: a tail wrapper whose jump target is unprobed
    /// completes at the target's first probed return above it
    /// (indistinguishable here from the target's own return); later
    /// probed calls in the same target invocation then count fresh.
    /// Documented, not exact.
    #[inline(always)]
    pub fn on_return(&mut self, slot: u32, ret_sp: u32) -> NestReturnVerdict {
        // Dead entries first (unrolled like the cascade: at most the
        // live prefix, one discard per step).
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
        // ONE load of the depth (see on_entry): every check and
        // every frames[] index reads a tested local, never the map
        // row twice.
        let depth = self.depth as usize;
        if depth == 0 || depth > NEST_DEPTH {
            return NestReturnVerdict::Legacy;
        }
        // Masked, never bare `depth - 1`: the mask bounds `top` to
        // [0, 7] by construction however the guard canonicalizes, so
        // both the kernel verifier and the counter-object checker
        // see a bounded index without relying on branch-narrowing
        // subtleties (the checker does not narrow `!=`). On live
        // paths the guard already proved `1 <= depth <= 8` and the
        // mask is the identity. `wrapping_sub` also skips the
        // debug underflow check, which would be a panic call in BPF.
        // The volatile stack roundtrip is load-bearing: LLVM proves
        // `depth`'s range from the guard and would otherwise delete
        // the mask the checkers must see; the volatile read is
        // opaque to its range analysis, so the mask survives.
        let tmp = depth.wrapping_sub(1);
        let unmasked = unsafe { core::ptr::read_volatile(&tmp) };
        let top = unmasked & (NEST_DEPTH - 1);
        // Unchecked, never `[]`: see the entry pushes. Only the
        // compared fields are read — no frame copy on the stack,
        // which the 6.6 512-byte combined limit cannot spare.
        // SAFETY: `top` is masked to [0, 7].
        let top_slot = unsafe { self.frames.get_unchecked(top).slot };
        let top_flags = unsafe { self.frames.get_unchecked(top).flags };
        let top_sp = unsafe { self.frames.get_unchecked(top).ret_sp };
        // Exact identity or nothing: no frame pops, but an unpopped
        // entry is discharged anyway — overflow entries never push,
        // so their Legacy returns are the only drain for the tally
        // their entries fed. A genuinely unmatched return only
        // deflates toward zero (saturating), never below it.
        if top_flags & NEST_POISONED != 0
            || top_sp != ret_sp
            || nest_match_slot(top_flags, top_slot) != slot
        {
            self.tally_sub(1);
            return NestReturnVerdict::Legacy;
        }
        // A pending skip: this return belongs to a newer invocation
        // of the same frame that could not push (see
        // `NEST_SKIP_ONE`), so it lands legacy without popping —
        // the entry's own return is still owed.
        if top_flags & NEST_SKIP_MASK != 0 {
            // SAFETY: `top` is masked to [0, 7] (see above).
            unsafe { self.frames.get_unchecked_mut(top) }.flags = top_flags - NEST_SKIP_ONE;
            self.tally_sub(1);
            return NestReturnVerdict::Legacy;
        }
        // SAFETY: `top` is masked to [0, 7] (see above).
        let top_object = unsafe { self.frames.get_unchecked(top).object };
        // One cascade expansion (see `cascade`): both the folded
        // target and an ordinary suppressed pop reach it with the
        // object whose tail links it may complete.
        let cascade_object = 'pop: {
            // Tail identity: a folded tail top's stored target
            // returned (the match above), so the cascade runs from
            // the frame itself with the target's discharge.
            if top_flags & (NEST_TAIL | NEST_DRAINED | NEST_FOLDED) == NEST_TAIL | NEST_FOLDED {
                break 'pop top_object;
            }
            // The pop reads the fields it needs; the frame storage stays
            // stale-but-valid past the live prefix (see the scan).
            let popped_flags = top_flags;
            if popped_flags & NEST_DRAINED != 0 {
                self.depth = top as u32;
                if popped_flags & NEST_SILENT != 0 {
                    // A suppressed invocation live at the drain: silent,
                    // like its pre-trip pop.
                    self.tally_sub(1);
                    return NestReturnVerdict::Silent;
                }
                // A completion record credits its banked slot (single
                // use: this pop consumed the record); like a counted
                // completion it discharges nothing.
                return NestReturnVerdict::Complete(
                    (popped_flags >> NEST_CREDIT_SHIFT) & NEST_SLOT_FIELD,
                );
            }
            let popped_object = top_object;
            let popped_suppressed = popped_flags & NEST_SUPPRESSED != 0;
            self.depth = top as u32;
            if !popped_suppressed {
                // A counted frame popped: its entry never fed the tally,
                // so the completion discharges nothing.
                return NestReturnVerdict::Complete(top_slot);
            }
            // Kind relay: a popped suppressed frame hands its length
            // kind to the kindless same-object frame directly below —
            // the counted ancestor when adjacent, or the next
            // suppressed relay when a same-object chain intervenes
            // (its own pop relays onward; a tail link's cascade
            // discard relays in `nest_cascade_step`). First nonzero
            // kind wins at every hop.
            let popped_kind = popped_flags & NEST_KIND_MASK;
            if popped_kind != 0 && top > 0 {
                // Masked like `top`, never bare `top - 1`: under the
                // guard LLVM may address the frame below as the top
                // frame's pointer minus one frame, an index range the
                // counter-object checker cannot narrow by `top > 0`
                // (`!=` is not narrowed). `(top + 7) & 7` is `top - 1`
                // on this path, and the mask is not an identity on
                // `top`'s range, so it survives.
                let below = (top + NEST_DEPTH - 1) & (NEST_DEPTH - 1);
                // SAFETY: `below` is masked to [0, 7].
                let frame = unsafe { self.frames.get_unchecked_mut(below) };
                if frame.object == popped_object && frame.flags & NEST_KIND_MASK == 0 {
                    frame.flags |= popped_kind;
                }
            }
            // A suppressed frame popped: its entry joins the cascade
            // discharge (one tally touch settles every discard).
            popped_object
        };
        self.cascade(1, cascade_object)
    }

    /// The tail-jump cascade from the current top after a suppressed
    /// return of `object` (`discarded` entries already settled by
    /// this return): suppressed tail links discard, the first
    /// counted tail link completes with this return. Unrolled (see
    /// the entry scan): at most the live prefix, each step popping
    /// exactly one frame. One fresh load per step, checked before
    /// the index it feeds. Eight steps drain any live prefix exactly
    /// when the depth is eight; anything else fails to compile.
    #[inline(always)]
    fn cascade(&mut self, discarded: u32, popped_object: u32) -> NestReturnVerdict {
        const _: () = assert!(NEST_DEPTH == 8);
        let mut discarded = discarded;
        let mut credit = u32::MAX;
        'cascade: {
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
            nest_cascade_step!(self, discarded, credit, popped_object, 'cascade);
        }
        self.tally_sub(discarded);
        if credit == u32::MAX {
            NestReturnVerdict::Silent
        } else {
            NestReturnVerdict::Complete(credit)
        }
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
mod tests {
    extern crate std;
    use super::{
        nest_entry_keeps_start, nest_match_slot, nest_on_return, nest_ret_sp, nest_sp_deeper,
        NestEntryVerdict, NestFrame, NestReturnVerdict, NestState, NEST_CREDIT_SHIFT, NEST_DEPTH,
        NEST_DRAINED, NEST_FOLDED, NEST_KIND_MASK, NEST_KIND_SHIFT, NEST_NO_TARGET, NEST_POISONED,
        NEST_SILENT, NEST_SKIP_MASK, NEST_SKIP_ONE, NEST_SUPPRESSED, NEST_TAIL,
        NEST_UNSETTLED_TRIP, SLOT_OBJECT_TAIL, SLOT_OBJECT_UNKNOWN,
    };
    use std::vec::Vec;

    /// One thread's NEST row exactly as the BPF entry/return wrappers
    /// drive it: counted/suppressed verdicts on entry (tripped entries
    /// drain the row in place and keep it — BPF deletes only at depth
    /// zero on a return, at thread exit, or at exec, never on a trip),
    /// top-matched pops with the tail cascade on return, row deleted
    /// at depth zero (and unconditionally at thread exit, which the
    /// kernel runs before the TID is reusable). `counted`/`suppressed`/
    /// `untracked` mirror the `STATS`/evidence outcomes per call;
    /// `completed` records every slot a return credited (up to 8), so
    /// cascade tests pin attribution; `trips` counts breaker trips.
    ///
    /// `calls` simulates the thread's real call stack, which supplies
    /// the return stack-pointer identity the kernel observes: every
    /// entry is a new invocation one frame deeper (`FRAME` bytes),
    /// except the jump target of a tail-marked entry, which shares
    /// the jumper's frame. `ret(slot)` returns the innermost live
    /// invocation of `slot` (what LIFO execution returns) with that
    /// invocation's `ret_sp`, ending every invocation at or above its
    /// frame; a return with no live invocation of the slot (an
    /// untracked callee whose entry was never observed) observes a
    /// stack pointer one frame below the innermost live frame.
    struct Thread {
        state: Option<NestState>,
        counted: u64,
        suppressed: u64,
        untracked: u64,
        legacy_returns: u64,
        completed: [u32; 8],
        completed_len: usize,
        completed_total: u64,
        trips: u64,
        start_gaps: u64,
        calls: Vec<(u32, u32, bool)>,
    }

    /// Return stack pointer of the outermost simulated frame.
    const STACK_BASE: u32 = 0x7fff_0000;
    /// Simulated frame size between nested invocations.
    const FRAME: u32 = 64;

    /// A `SLOT_OBJECT` cell for `object`, tail-marked when `is_tail`.
    fn cell(object: u32, is_tail: bool) -> u32 {
        object | if is_tail { SLOT_OBJECT_TAIL } else { 0 }
    }

    /// Direct-state entry for tests that drive one row without the
    /// call-stack simulation (identity irrelevant to their frames).
    fn enter(
        state: &mut NestState,
        slot: u32,
        object: u32,
        is_tail: bool,
        kind: u8,
    ) -> NestEntryVerdict {
        state.on_entry(slot, cell(object, is_tail), kind, STACK_BASE)
    }

    impl Thread {
        fn new() -> Self {
            Self {
                state: None,
                counted: 0,
                suppressed: 0,
                untracked: 0,
                legacy_returns: 0,
                completed: [0; 8],
                completed_len: 0,
                completed_total: 0,
                trips: 0,
                start_gaps: 0,
                calls: Vec::new(),
            }
        }

        fn completed(&self) -> &[u32] {
            &self.completed[..self.completed_len]
        }

        fn entry(&mut self, slot: u32, object: u32) {
            self.entry_tail(slot, object, false);
        }

        fn entry_tail(&mut self, slot: u32, object: u32, is_tail: bool) {
            self.entry_full(slot, object, is_tail, 0);
        }

        fn entry_kind(&mut self, slot: u32, object: u32, kind: u8) {
            self.entry_full(slot, object, false, kind);
        }

        /// The next invocation's return stack pointer (see `calls`).
        fn next_sp(&mut self) -> u32 {
            match self.calls.last_mut() {
                None => STACK_BASE,
                Some(top) if top.2 => {
                    // The tail jumper's target runs in its frame.
                    top.2 = false;
                    top.1
                }
                Some(top) => top.1 - FRAME,
            }
        }

        fn entry_full(&mut self, slot: u32, object: u32, is_tail: bool, kind: u8) {
            let ret_sp = self.next_sp();
            self.calls.push((slot, ret_sp, is_tail));
            if object == SLOT_OBJECT_UNKNOWN {
                self.counted += 1;
                return;
            }
            let state = self.state.get_or_insert_default();
            let verdict = state.on_entry(slot, cell(object, is_tail), kind, ret_sp);
            if verdict != NestEntryVerdict::Suppress
                && !nest_entry_keeps_start(verdict, cell(object, is_tail))
            {
                self.start_gaps += 1;
            }
            match verdict {
                NestEntryVerdict::Count => self.counted += 1,
                NestEntryVerdict::Suppress => self.suppressed += 1,
                NestEntryVerdict::Untracked => {
                    self.counted += 1;
                    self.untracked += 1;
                }
                NestEntryVerdict::Tripped => {
                    state.drain_tripped(slot, ret_sp);
                    self.trips += 1;
                    self.counted += 1;
                    self.untracked += 1;
                }
            }
        }

        /// The stack pointer `slot`'s innermost live invocation
        /// returns at, ending its frame (see `calls`).
        fn return_sp(&mut self, slot: u32) -> u32 {
            let Some(pos) = self.calls.iter().rposition(|call| call.0 == slot) else {
                return self.calls.last().map_or(STACK_BASE, |top| top.1 - FRAME);
            };
            let ret_sp = self.calls[pos].1;
            self.calls.truncate(pos);
            while self.calls.last().is_some_and(|call| call.1 == ret_sp) {
                self.calls.pop();
            }
            ret_sp
        }

        fn ret(&mut self, slot: u32) {
            let ret_sp = self.return_sp(slot);
            let Some(state) = self.state.as_mut() else {
                self.legacy_returns += 1;
                return;
            };
            match state.on_return(slot, ret_sp) {
                NestReturnVerdict::Silent => {}
                NestReturnVerdict::Complete(credit) => {
                    // Pin attribution for the first eight; longer
                    // runs assert the total (never overflow).
                    if self.completed_len < self.completed.len() {
                        self.completed[self.completed_len] = credit;
                        self.completed_len += 1;
                    }
                    self.completed_total += 1;
                }
                NestReturnVerdict::Legacy => self.legacy_returns += 1,
            }
            if state.is_empty() {
                self.state = None;
            }
        }

        /// A longjmp out of the innermost `levels` invocations (and
        /// every invocation sharing an ended frame): they end with no
        /// return probe, and the row is not told. The next entry
        /// reuses the first ended frame's stack pointer.
        fn abandon(&mut self, levels: usize) {
            let keep = self.calls.len() - levels;
            let ended = self.calls[keep].1;
            self.calls.truncate(keep);
            while self.calls.last().is_some_and(|call| call.1 == ended) {
                self.calls.pop();
            }
        }

        /// The thread-exit hook: the row goes unconditionally, so a
        /// recycled TID starts outermost, never nested under a dead
        /// thread's calls.
        fn exit(&mut self) {
            self.state = None;
            self.calls.clear();
        }
    }

    /// NSS FIPS shape: one thread, one object, the `FC_*` wrapper slot
    /// calling the `C_*`/`NSC_*` implementation slot. Two probes, one
    /// application call: the outer counts, the inner suppresses.
    /// Same length kind on both sides (production `C_Sign` kind).
    #[test]
    fn fc_wrapper_calling_nsc_counts_one_call() {
        let mut thread = Thread::new();
        let (softokn, fc_sign, c_sign) = (1, 10, 11);
        let sign_kind = kind_of("C_Sign");
        thread.entry_kind(fc_sign, softokn, sign_kind);
        thread.entry_kind(c_sign, softokn, sign_kind);
        thread.ret(c_sign);
        thread.ret(fc_sign);
        assert_eq!(thread.counted, 1, "one application call counts once");
        assert_eq!(thread.suppressed, 1, "the nested inner is internal");
        assert_eq!(thread.untracked, 0);
        assert_eq!(thread.legacy_returns, 0);
        assert!(thread.state.is_none(), "the row drains with the call");
    }

    /// Twin: two separate application calls through the same table
    /// count twice; suppression only nests, never sequences.
    #[test]
    fn two_separate_calls_count_two() {
        let mut thread = Thread::new();
        let (softokn, c_sign) = (1, 11);
        for _ in 0..2 {
            thread.entry(c_sign, softokn);
            thread.ret(c_sign);
        }
        assert_eq!(thread.counted, 2);
        assert_eq!(thread.suppressed, 0);
        assert!(thread.state.is_none());
    }

    /// Twin: sequential calls through two different tables of the
    /// same object (the application using the C table, then the FC
    /// table) count twice; different tables are not hidden.
    #[test]
    fn sequential_calls_through_two_tables_count_two() {
        let mut thread = Thread::new();
        let (softokn, fc_sign, c_sign) = (1, 10, 11);
        thread.entry(c_sign, softokn);
        thread.ret(c_sign);
        thread.entry(fc_sign, softokn);
        thread.ret(fc_sign);
        assert_eq!(thread.counted, 2);
        assert_eq!(thread.suppressed, 0);
    }

    /// The p11-kit proxy shape is cross-object nesting: the proxy
    /// entry and the backend entry both count here (the render layer
    /// splits them into forwarding vs logical). Suppression must
    /// never hide a call the application made through another object.
    #[test]
    fn cross_object_nesting_counts_both_layers() {
        let mut thread = Thread::new();
        let (proxy, backend) = (1, 2);
        thread.entry(20, proxy);
        thread.entry(30, backend);
        thread.ret(30);
        thread.ret(20);
        assert_eq!(thread.counted, 2, "proxy and backend both count");
        assert_eq!(thread.suppressed, 0);
    }

    /// A same-object call nested three deep still suppresses: any
    /// in-flight same-object frame makes the entry internal, not only
    /// the innermost one.
    #[test]
    fn deep_same_object_nesting_suppresses() {
        let mut thread = Thread::new();
        let (provider, other) = (1, 2);
        thread.entry(40, provider);
        thread.entry(50, other);
        thread.entry(41, provider);
        thread.ret(41);
        thread.ret(50);
        thread.ret(40);
        assert_eq!(thread.counted, 2, "outer provider + middle other");
        assert_eq!(thread.suppressed, 1, "inner provider is internal");
    }

    /// Past the tracked depth the entry counts normally and names
    /// itself untracked; its return falls through to the legacy path
    /// because nothing was pushed for it.
    #[test]
    fn overflow_counts_normally_and_names_untracked() {
        let mut thread = Thread::new();
        for slot in 0..NEST_DEPTH as u32 {
            thread.entry(slot, 1 + slot);
        }
        assert_eq!(thread.counted, NEST_DEPTH as u64);
        thread.entry(100, 200);
        assert_eq!(thread.counted, NEST_DEPTH as u64 + 1);
        assert_eq!(thread.untracked, 1);
        thread.ret(100);
        assert_eq!(thread.legacy_returns, 1, "no frame was pushed");
        for slot in (0..NEST_DEPTH as u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.legacy_returns, 1);
        assert!(thread.state.is_none());
    }

    /// A thread that dies inside a call leaves no row for a recycled
    /// TID: the exit hook deletes unconditionally, so the new
    /// thread's first call counts outermost.
    #[test]
    fn thread_exit_deletes_the_row_for_recycled_tids() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        assert_eq!(thread.counted, 1);
        thread.exit();
        thread.entry(11, 1);
        assert_eq!(thread.counted, 2, "stale outer must not suppress");
        assert_eq!(thread.suppressed, 0);
        thread.ret(11);
        assert!(thread.state.is_none());
    }

    /// A return for a slot the entry never pushed (attach gap,
    /// untracked entry, unknown slot) falls through to the legacy
    /// path and leaves tracked frames alone.
    #[test]
    fn unmatched_return_leaves_tracked_frames() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        thread.ret(99);
        assert_eq!(thread.legacy_returns, 1);
        thread.ret(10);
        assert_eq!(thread.legacy_returns, 1);
        assert_eq!(thread.counted, 1);
        assert!(thread.state.is_none());
    }

    /// Unknown-object slots with no pre-existing row stay exactly
    /// legacy: every entry counts, every return is legacy. (Under a
    /// live row their returns still pass the tally discharge; see
    /// `unknown_object_returns_deflate_a_stuck_tally`.)
    #[test]
    fn unknown_object_slots_stay_exactly_legacy() {
        let mut thread = Thread::new();
        thread.entry(10, SLOT_OBJECT_UNKNOWN);
        thread.entry(11, SLOT_OBJECT_UNKNOWN);
        thread.ret(11);
        thread.ret(10);
        assert_eq!(thread.counted, 2);
        assert_eq!(thread.suppressed, 0);
        assert_eq!(thread.legacy_returns, 2);
        assert!(thread.state.is_none());
    }

    /// Direct unit test for the unknown-object entry guard: the
    /// `Thread` harness prefilters unknown objects before calling
    /// `on_entry`, so only a direct call executes the guard. Unknown
    /// entries count without pushing, feeding, or suppressing — even
    /// back-to-back, where a dead guard would nest the second entry
    /// inside the first (both carry object 0). Defense-in-depth: all
    /// BPF callers prefilter first; this pins the inner contract.
    #[test]
    fn unknown_object_entries_count_without_pushing_or_feeding() {
        let mut state = NestState::default();
        for _ in 0..2 {
            assert_eq!(
                enter(&mut state, 10, SLOT_OBJECT_UNKNOWN, false, 0),
                NestEntryVerdict::Count,
                "unknown entries count"
            );
        }
        assert_eq!(state.depth, 0, "unknown entries never push");
        assert_eq!(state.unsettled_now(), 0, "unknown entries never feed");
    }

    /// Same-slot recursion (one probed address reentered on its own
    /// thread) suppresses the inner firing: the application called
    /// once.
    #[test]
    fn same_slot_recursion_suppresses_the_inner_firing() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        thread.entry(10, 1);
        thread.ret(10);
        thread.ret(10);
        assert_eq!(thread.counted, 1);
        assert_eq!(thread.suppressed, 1);
        assert!(thread.state.is_none());
    }

    /// The frozen map inventory pins the NEST value at 136 bytes
    /// (eight 16-byte frames carrying the return stack-pointer
    /// identity); the layout stays byte-stable or the freeze names
    /// the drift.
    #[test]
    fn nest_state_layout_pins_the_frozen_map_value() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<NestFrame>(), 16);
        assert_eq!(offset_of!(NestFrame, slot), 0);
        assert_eq!(offset_of!(NestFrame, object), 4);
        assert_eq!(offset_of!(NestFrame, flags), 8);
        assert_eq!(offset_of!(NestFrame, ret_sp), 12);
        assert_eq!(size_of::<NestState>(), 136);
        assert_eq!(align_of::<NestState>(), 4);
        assert_eq!(offset_of!(NestState, depth), 0);
        assert_eq!(offset_of!(NestState, unsettled), 4);
        assert_eq!(offset_of!(NestState, frames), 8);
    }

    /// A corrupt depth (past the frame array) falls through to
    /// the legacy path on both sides instead of indexing out of
    /// bounds: the entry counts untracked, the return is legacy.
    #[test]
    fn corrupt_depth_falls_through_to_legacy() {
        let mut state = NestState {
            depth: 99,
            ..Default::default()
        };
        assert_eq!(
            enter(&mut state, 10, 1, false, 0),
            NestEntryVerdict::Untracked
        );
        assert_eq!(state.on_return(10, STACK_BASE), NestReturnVerdict::Legacy);
    }

    /// Interleaved threads track independently: nesting on one
    /// thread never suppresses another thread's outermost call.
    #[test]
    fn threads_track_independently() {
        let mut first = Thread::new();
        let mut second = Thread::new();
        first.entry(10, 1);
        second.entry(11, 1);
        second.ret(11);
        first.ret(10);
        assert_eq!(first.counted + second.counted, 2);
        assert_eq!(first.suppressed + second.suppressed, 0);
    }

    /// Kryoptic tail-jump shape (F-R6-1): the exported wrapper never
    /// executes a return; its jump target's single return completes
    /// the app-called wrapper. Two entries, one return, one external
    /// call — and no stuck frame, so the thread stays healthy.
    #[test]
    fn tail_jump_double_fire_counts_once_at_wrapper() {
        let mut thread = Thread::new();
        let (kryoptic, wrapper, imp) = (1, 20, 21);
        for _ in 0..2 {
            thread.entry_tail(wrapper, kryoptic, true);
            thread.entry(imp, kryoptic);
            thread.ret(imp);
        }
        assert_eq!(thread.counted, 2, "each export call counts once");
        assert_eq!(thread.suppressed, 2, "each jump firing is internal");
        assert_eq!(
            thread.completed(),
            &[wrapper, wrapper],
            "credited to the export"
        );
        assert_eq!(thread.untracked, 0);
        assert_eq!(thread.legacy_returns, 0);
        assert!(thread.state.is_none(), "no stuck frame");
    }

    /// Twin: direct table calls to the impl (no wrapper) count at the
    /// impl; the GetInterfaceList 1+7 shape splits 1 export + 6 direct.
    #[test]
    fn tail_direct_impl_call_counts_at_impl() {
        let mut thread = Thread::new();
        let (kryoptic, wrapper, imp) = (1, 20, 21);
        thread.entry_tail(wrapper, kryoptic, true);
        thread.entry(imp, kryoptic);
        thread.ret(imp);
        thread.entry(imp, kryoptic);
        thread.ret(imp);
        assert_eq!(thread.counted, 2);
        assert_eq!(thread.suppressed, 1);
        assert_eq!(thread.completed(), &[wrapper, imp]);
        assert!(thread.state.is_none());
    }

    /// A chain of tail jumps completes once at the head: middle links
    /// discard silently, the app-called wrapper takes the credit.
    #[test]
    fn tail_chain_completes_once_at_head() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry_tail(21, 1, true);
        thread.entry(22, 1);
        thread.ret(22);
        assert_eq!(thread.counted, 1);
        assert_eq!(thread.suppressed, 2);
        assert_eq!(thread.completed(), &[20]);
        assert!(thread.state.is_none());
    }

    /// A tail jump nested under a normal outer call: the cascade
    /// stops at the non-tail outer, which completes on its own return.
    #[test]
    fn tail_nested_under_outer_preserves_outer() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.ret(21);
        thread.ret(10);
        assert_eq!(thread.counted, 1, "only the outer is external");
        assert_eq!(thread.suppressed, 2);
        assert_eq!(thread.completed(), &[10]);
        assert!(thread.state.is_none());
    }

    /// A wrongly-marked normal function still counts exactly once:
    /// the cascade completes it early (details shift to the inner
    /// return) and its real return lands legacy — honest noise, exact
    /// count. Precision in the tail detector keeps this shape rare.
    #[test]
    fn wrong_tail_mark_keeps_counts_exact() {
        let mut thread = Thread::new();
        // Marked tail, but actually calls and returns normally.
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.ret(21);
        thread.ret(20);
        assert_eq!(thread.counted, 1);
        assert_eq!(thread.suppressed, 1);
        assert_eq!(thread.completed(), &[20]);
        assert_eq!(
            thread.legacy_returns, 1,
            "the real return finds its frame consumed"
        );
        assert!(thread.state.is_none());
    }

    /// Rewrite of `breaker_trips_on_unmarked_tail_wrapper` (that
    /// test pinned the F1 bug: its traffic — a never-popping outer
    /// plus balanced suppressed pairs — is event-for-event identical
    /// to one long-lived genuine outer call with balanced internal
    /// calls, so no online rule can trip on one without tripping on
    /// the other). New rule: balanced traffic never trips, period.
    /// The stuck frame still suppresses (documented residual:
    /// indistinguishable from a live outer; see the module docs),
    /// and the trip moved to entries that never pop (see
    /// `stuck_frame_with_entry_flood_trips`).
    #[test]
    fn balanced_traffic_under_stuck_frame_never_trips() {
        let mut thread = Thread::new();
        // First export call through an UNMARKED wrapper: counted, stuck.
        thread.entry(20, 1);
        thread.entry(21, 1);
        thread.ret(21);
        assert_eq!((thread.counted, thread.suppressed), (1, 1));
        assert!(thread.state.is_some(), "the unmarked frame sticks");
        // 300 balanced pairs oscillate depth 1<->2; the tally
        // oscillates 0<->1 with them and never trips.
        for _ in 0..300 {
            thread.entry(30, 1);
            thread.ret(30);
        }
        assert_eq!(thread.untracked, 0, "balanced traffic never trips");
        assert_eq!(thread.suppressed, 1 + 300);
        assert_eq!(thread.counted, 1);
        assert!(thread.state.is_some(), "the stuck frame is still live");
        // Residual, pinned honestly: the stuck frame still suppresses
        // a later call exactly as a live outer would — the two shapes
        // are indistinguishable online (module docs).
        thread.entry(30, 1);
        thread.ret(30);
        assert_eq!((thread.counted, thread.suppressed), (1, 302));
        assert_eq!(thread.untracked, 0);
    }

    /// F1 killing test: one long-lived outer application call with a
    /// thousand sequential balanced internal calls (the
    /// provider-self-test shape) counts exactly once and never trips
    /// the breaker. Balanced returns discharge the tally as fast as
    /// suppressed entries feed it.
    #[test]
    fn thousand_balanced_inners_count_once_without_trip() {
        let mut thread = Thread::new();
        let (provider, outer, inner) = (1, 10, 11);
        thread.entry(outer, provider);
        for _ in 0..1000 {
            thread.entry(inner, provider);
            thread.ret(inner);
        }
        thread.ret(outer);
        assert_eq!(thread.counted, 1, "one application call counts once");
        assert_eq!(thread.suppressed, 1000, "every inner is internal");
        assert_eq!(thread.untracked, 0, "balanced traffic never trips");
        assert_eq!(thread.legacy_returns, 0);
        assert!(thread.state.is_none(), "the row drains with the call");
    }

    /// A stuck-frame flood (outer, then 255 same-object entries: seven
    /// suppressed pushes, then depth-overflow untracked) keeps the row;
    /// the 256th trips, drains, and counts legacy with untracked
    /// evidence. The seven suppressed invocations are still live, so
    /// each keeps an exact silencer (object zero: nothing suppresses
    /// under them); the counted outer drops to the legacy path. The
    /// unwind is exact — every untracked return lands legacy, every
    /// tracked inner leaves silently, the outer runs legacy on its
    /// own START — and the thread is healthy afterwards with the
    /// tally reset.
    #[test]
    fn stuck_frame_with_entry_flood_trips() {
        let mut thread = Thread::new();
        thread.entry(20, 1);
        for round in 0..255 {
            thread.entry(30, 1);
            assert_eq!(
                thread.trips, 0,
                "no trip before 256 unpopped (round {round})"
            );
        }
        thread.entry(30, 1);
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7, "one silencer per live suppressed inner");
        assert!(
            live(state)
                .iter()
                .all(|frame| frame.slot == 30 && frame.flags == NEST_DRAINED | NEST_SILENT),
            "silencers only"
        );
        assert_eq!(state.tally(), 0, "the drain resets the tally");
        assert_eq!(thread.counted, 250, "outer + 248 overflow + tripped");
        assert_eq!(thread.suppressed, 7, "seven pushes filled the depth");
        assert_eq!(thread.untracked, 249, "248 overflow + tripped entry");
        // Unwind: tripped entry and 248 overflow returns land legacy
        // (their own STARTs), the seven tracked inners leave silently
        // on their silencers, the outer runs legacy on its own START.
        for _ in 0..249 {
            thread.ret(30);
        }
        assert_eq!(thread.legacy_returns, 249);
        assert_eq!(thread.state.as_ref().unwrap().depth, 7, "silencers wait");
        for _ in 0..7 {
            thread.ret(30);
        }
        assert_eq!(thread.legacy_returns, 249, "silencers leave silently");
        assert!(thread.state.is_none(), "the last silencer empties the row");
        thread.ret(20);
        assert_eq!(thread.legacy_returns, 250, "the outer runs legacy");
        // Post-trip traffic: a fresh outer plus 300 balanced inners
        // never trip and suppress normally.
        thread.entry(20, 1);
        for _ in 0..300 {
            thread.entry(30, 1);
            thread.ret(30);
        }
        thread.ret(20);
        assert_eq!(thread.trips, 1, "drain reset the tally");
        assert_eq!(thread.counted, 251, "tripped entry + fresh outer");
        assert_eq!(thread.suppressed, 7 + 300);
        assert_eq!(thread.untracked, 249);
        assert_eq!(thread.completed(), &[20]);
        assert!(thread.state.is_none());
    }

    /// Post-trip stray-return guard: a drained row can sit at depth
    /// zero with stale frames in storage (BPF keeps the row on a
    /// trip). A return must land legacy through the depth-zero guard
    /// — never pop a stale frame and resurrect the depth. Kills a
    /// removed `depth == 0` half of the guard: the stale suppressed
    /// slot-30 frame at storage index 7 would otherwise pop silent
    /// and resurrect depth 7. The thread twin floods with counted
    /// frames only, so its drain keeps nothing (depth zero) and the
    /// stray return of the tripped entry lands legacy.
    #[test]
    fn post_trip_stray_return_sees_the_drained_row_as_legacy() {
        let mut state = row(&[frame(30, 1, NEST_SUPPRESSED, 1000); 8]);
        state.depth = 0;
        assert_eq!(state.on_return(30, 1000), NestReturnVerdict::Legacy);
        assert_eq!(state.depth, 0, "no resurrection");

        let mut thread = Thread::new();
        for slot in 20..28u32 {
            thread.entry(slot, slot);
        }
        for _ in 0..256 {
            thread.entry(30, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th overflow entry trips");
        assert_eq!(
            thread.state.as_ref().unwrap().depth,
            0,
            "counted frames drop: their returns own their STARTs"
        );
        thread.ret(30);
        assert_eq!(thread.legacy_returns, 1, "stray return lands legacy");
        assert!(thread.state.is_none(), "empty row dies after the return");
    }

    /// Abandoned silencers: when the suppressed inners live at a trip
    /// end without their returns firing (the outer returns past
    /// them), the outer's shallower return discards every silencer
    /// before it is matched, so the tracker does not stay clogged.
    #[test]
    fn abandoned_silencers_are_discarded_by_the_outer_return() {
        let mut thread = Thread::new();
        thread.entry(20, 1);
        for _ in 0..256 {
            thread.entry(30, 1);
        }
        assert_eq!(thread.trips, 1);
        assert_eq!(thread.state.as_ref().unwrap().depth, 7);
        thread.ret(20);
        assert_eq!(thread.legacy_returns, 1, "the outer runs legacy");
        assert!(thread.state.is_none(), "every abandoned silencer discarded");
        thread.entry(20, 1);
        thread.entry(30, 1);
        assert_eq!(thread.suppressed, 7 + 1, "nesting works again");
        thread.ret(30);
        thread.ret(20);
        assert_eq!(thread.completed(), &[20]);
    }

    /// Trip-orphan guard (F2): a counted tail wrapper's START must
    /// still complete when its suppressed implementation returns
    /// after a breaker trip drained the row. Sequence: counted tail
    /// wrapper (slot 20), suppressed impl (slot 21, the jump target
    /// in the wrapper's frame), six suppressed inners to fill the
    /// depth, then overflow entries to the trip; unwind. The drain
    /// keeps a completion record keyed on the impl's exact return
    /// (credit 20) and a silencer per inner; the inners leave
    /// silently, the impl's return completes the wrapper exactly
    /// once, and a repeated return lands legacy without a second
    /// credit. Without the record the impl's return lands legacy at
    /// a slot with no START and the wrapper's START is orphaned
    /// (reported "still running at capture end").
    #[test]
    fn trip_keeps_the_counted_tail_wrapper_completion() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        // Seven feeds so far (impl + six inners); the 249th overflow
        // entry is the 256th unpopped entry and trips.
        for _ in 0..249 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        assert_eq!(thread.counted, 1 + 248 + 1);
        assert_eq!(thread.suppressed, 7);
        assert_eq!(thread.untracked, 248 + 1);
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7, "one record plus six silencers");
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        // Unwind the six inners: each leaves silently on its own
        // silencer (they opened no START).
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.legacy_returns, 0);
        assert_eq!(thread.completed(), &[] as &[u32]);
        // The impl's return fires the record: the wrapper completes
        // exactly once.
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "wrapper credited once");
        assert!(thread.state.is_none(), "record consumed, row dies");
        // A repeated return lands legacy: no double credit.
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "no second credit");
        assert_eq!(thread.legacy_returns, 1);
    }

    /// Drain-record object rule: a counted tail frame keeps a
    /// completion record only when the first returning suppressed
    /// frame above it belongs to the SAME object (its
    /// implementation). Here that frame belongs to another object
    /// ([10c/1, 20cT/2, 21s/1]: 21 nests under 10, not 20), so the
    /// drain keeps no record: 21 keeps a silencer like the other
    /// suppressed inners, its return credits nothing, and the
    /// wrapper keeps today's orphan behavior rather than completing
    /// on an unrelated return with a wrong RV.
    #[test]
    fn drain_keeps_no_record_for_a_foreign_object_neighbor() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        thread.entry_tail(20, 2, true);
        thread.entry(21, 1);
        assert_eq!(thread.suppressed, 1, "21 nests under 10");
        // One suppressed feed (21) plus five more suppressed to fill
        // the depth, then overflow: the 250th overflow entry is the
        // 256th unpopped entry and trips.
        for _ in 0..255 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 6, "21 and five inners, silencers only");
        assert!(
            live(state)
                .iter()
                .all(|frame| frame.flags == NEST_DRAINED | NEST_SILENT),
            "no record: 21's object differs from 20's"
        );
        thread.ret(21);
        assert_eq!(thread.completed(), &[] as &[u32]);
        assert_eq!(thread.legacy_returns, 0, "21 leaves on its silencer");
    }

    /// F1 slow-leak guard: entries outpacing returns (+2/-1 per round)
    /// accumulate one unpopped entry per round and trip exactly when
    /// the net reaches 256 — a decrement, not a reset, catches leaks.
    #[test]
    fn slow_leak_trips_at_net_256() {
        let mut state = NestState::default();
        assert_eq!(enter(&mut state, 20, 1, false, 0), NestEntryVerdict::Count);
        for round in 1..=254u32 {
            let first = enter(&mut state, 30, 1, false, 0);
            assert_ne!(first, NestEntryVerdict::Tripped, "round {round}");
            let second = enter(&mut state, 31, 1, false, 0);
            assert_ne!(second, NestEntryVerdict::Tripped, "round {round}");
            let _ = state.on_return(31, STACK_BASE);
        }
        // Round 255: the first entry reaches net 255, the second trips.
        assert_ne!(
            enter(&mut state, 30, 1, false, 0),
            NestEntryVerdict::Tripped,
            "net 255 holds"
        );
        assert_eq!(
            enter(&mut state, 31, 1, false, 0),
            NestEntryVerdict::Tripped,
            "net 256 trips"
        );
    }

    /// Suppressed-path trip guard: counted completions discharge
    /// nothing, so counted traffic unwinding beneath overflow residue
    /// leaves the tally high at a shallow depth — and the next
    /// suppressed push trips exactly at 256 through the suppressed
    /// path, not the depth-cap path. Kills a deleted suppressed-path
    /// trip check (the trip would slip to a later overflow entry).
    #[test]
    fn suppressed_path_trip_fires_at_256_under_unwound_counted_frames() {
        let mut thread = Thread::new();
        // Eight counted pushes: distinct objects, tally stays 0.
        for slot in 0..8u32 {
            thread.entry(slot, 100 + slot);
        }
        assert_eq!(thread.counted, 8);
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        // 250 overflow entries at the full depth: tally 250, no trip.
        for _ in 0..250 {
            thread.entry(50, 999);
        }
        assert_eq!(thread.trips, 0);
        assert_eq!(thread.untracked, 250);
        // Seven counted pops unwind to depth 1; the tally stays 250
        // because counted completions discharge nothing.
        for slot in (1..8u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 1);
        assert_eq!(thread.state.as_ref().unwrap().unsettled_now(), 250);
        // Five suppressed pushes nest under frame 0: tally 255.
        for _ in 0..5 {
            thread.entry(60, 100);
        }
        assert_eq!(thread.trips, 0);
        assert_eq!(thread.state.as_ref().unwrap().depth, 6);
        // The 256th unpopped entry trips through the suppressed path
        // (depth 6 < 8, so the cap path cannot fire).
        thread.entry(60, 100);
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        assert_eq!(thread.counted, 8 + 250 + 1);
        assert_eq!(thread.suppressed, 5);
        assert_eq!(thread.untracked, 250 + 1);
    }

    /// Unknown-object deflate window (accepted residual): an
    /// unknown-object entry skips the tracker without feeding, but
    /// its return still runs `on_return` and — mismatching the live
    /// top — discharges one tally entry it never fed. Repeated
    /// unknown traffic under a live row therefore deflates the tally
    /// toward zero instead of tripping. Pinned as the chosen
    /// semantic: the trigger needs a disclosed publish failure, and
    /// the failure mode is delayed trip, never a double count.
    #[test]
    fn unknown_object_returns_deflate_a_stuck_tally() {
        let mut thread = Thread::new();
        thread.entry(20, 1);
        for slot in 31..35u32 {
            thread.entry(slot, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().unsettled_now(), 4);
        // Four balanced unknown pairs: each counts its entry and its
        // legacy return, and each return deflates one tally entry.
        for _ in 0..4 {
            thread.entry(40, SLOT_OBJECT_UNKNOWN);
            thread.ret(40);
        }
        assert_eq!(thread.state.as_ref().unwrap().unsettled_now(), 0);
        assert_eq!(thread.trips, 0, "deflated tally never trips");
        assert_eq!(thread.counted, 1 + 4);
        assert_eq!(thread.suppressed, 4);
        assert_eq!(thread.legacy_returns, 4);
    }

    /// Kryoptic-scale guard: 300 sequential tail chains nested under
    /// one live outer leave no tally residue. Each chain feeds three
    /// suppressed entries and pops all three (impl pop + cascade
    /// discards of both suppressed tail links); the live outer keeps
    /// the row (and any residue) alive across chains exactly as BPF
    /// would — BPF deletes the row at depth zero, so sequential
    /// unwinding chains could never pile residue. Kills a cascade
    /// that forgets to discharge discards (residue +2/chain would
    /// trip at #128 and inflate the counted total past the drain).
    #[test]
    fn nested_tail_chains_leave_no_tally() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        for _ in 0..300 {
            thread.entry_tail(20, 1, true);
            thread.entry_tail(21, 1, true);
            thread.entry(22, 1);
            thread.ret(22);
        }
        thread.ret(10);
        assert_eq!(thread.counted, 1, "only the outer is external");
        assert_eq!(thread.suppressed, 300 * 3);
        assert_eq!(thread.untracked, 0, "chains leave no residue");
        assert_eq!(thread.completed(), &[10]);
        assert!(thread.state.is_none());
    }

    /// Thirty sequential 20-deep balanced same-object recursions
    /// under one live outer leave no tally residue: overflow entries
    /// feed the tally and their Legacy returns drain it back, and the
    /// live outer keeps the row (and any residue) alive across
    /// recursions exactly as BPF would — BPF deletes the row at depth
    /// zero, so fully unwinding recursions could never pile residue.
    /// Kills a Legacy path that forgets to discharge (residue
    /// +13/recursion would trip mid-way and inflate the counted total
    /// past the drain).
    #[test]
    fn repeated_deep_recursion_under_outer_leaves_no_tally() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        for _ in 0..30 {
            for slot in 0..20u32 {
                thread.entry(slot, 1);
            }
            for slot in (0..20u32).rev() {
                thread.ret(slot);
            }
        }
        thread.ret(10);
        assert_eq!(thread.counted, 1 + 30 * 13, "outer + overflow");
        assert_eq!(thread.suppressed, 30 * 7);
        assert_eq!(thread.untracked, 30 * 13, "overflow entries named");
        assert_eq!(thread.legacy_returns, 30 * 13);
        assert_eq!(thread.completed(), &[10], "only the outer completes");
        assert!(thread.state.is_none());
    }

    /// Counted traffic neither feeds the tally nor masks it: counted
    /// entries don't reset (a cross-object call between stuck entries
    /// must not erase the stuck signal) and counted returns don't
    /// discharge. Kills both directions (reset restored, decrement
    /// added): either would miss the trip below.
    #[test]
    fn counted_traffic_neither_masks_nor_feeds_the_tally() {
        let mut state = NestState::default();
        assert_eq!(enter(&mut state, 20, 1, false, 0), NestEntryVerdict::Count);
        for _ in 0..5 {
            assert_eq!(
                enter(&mut state, 30, 1, false, 0),
                NestEntryVerdict::Suppress
            );
        }
        // Three balanced cross-object pairs between stuck entries:
        // the tally stays 5 through all six verdicts.
        for _ in 0..3 {
            assert_eq!(enter(&mut state, 40, 2, false, 0), NestEntryVerdict::Count);
            assert_eq!(
                state.on_return(40, STACK_BASE),
                NestReturnVerdict::Complete(40)
            );
        }
        assert_eq!(state.unsettled_now(), 5);
        for _ in 0..250 {
            assert_ne!(
                enter(&mut state, 30, 1, false, 0),
                NestEntryVerdict::Tripped
            );
        }
        assert_eq!(
            enter(&mut state, 30, 1, false, 0),
            NestEntryVerdict::Tripped
        );
    }

    /// Exact-tally pins for the two asymmetric discharges: a counted
    /// frame completed by a tail cascade discharges nothing (its entry
    /// never fed), and every unmatched return discharges exactly one
    /// (never two, never zero).
    #[test]
    fn tally_discharges_exactly_per_rule() {
        // Flood to 100 (7 pushes + 93 depth-overflow entries at the
        // top slot), unwind in LIFO order — the 93 overflow returns
        // land legacy by bypass without popping, then the 7 pushed
        // frames pop silent — then one tail single whose counted
        // wrapper completes by cascade.
        let mut state = NestState::default();
        assert_eq!(enter(&mut state, 20, 1, false, 0), NestEntryVerdict::Count);
        for _ in 0..100 {
            let _ = enter(&mut state, 30, 1, false, 0);
        }
        assert_eq!(state.unsettled_now(), 100);
        for _ in 0..93 {
            assert_eq!(state.on_return(30, STACK_BASE), NestReturnVerdict::Legacy);
        }
        assert_eq!(state.unsettled_now(), 7);
        for _ in 0..7 {
            assert_eq!(state.on_return(30, STACK_BASE), NestReturnVerdict::Silent);
        }
        assert_eq!(
            state.on_return(20, STACK_BASE),
            NestReturnVerdict::Complete(20)
        );
        assert_eq!(state.unsettled_now(), 0);
        assert_eq!(enter(&mut state, 40, 1, true, 0), NestEntryVerdict::Count);
        assert_eq!(
            enter(&mut state, 41, 1, false, 0),
            NestEntryVerdict::Suppress
        );
        assert_eq!(
            state.on_return(41, STACK_BASE),
            NestReturnVerdict::Complete(40)
        );
        assert_eq!(
            state.unsettled_now(),
            0,
            "counted cascade pop discharges nothing"
        );
        // Flood to 200, then 150 unmatched returns discharge exactly
        // one each.
        let mut stray = NestState::default();
        assert_eq!(enter(&mut stray, 20, 1, false, 0), NestEntryVerdict::Count);
        for _ in 0..200 {
            let _ = enter(&mut stray, 30, 1, false, 0);
        }
        assert_eq!(stray.unsettled_now(), 200);
        for _ in 0..150 {
            assert_eq!(stray.on_return(999, STACK_BASE), NestReturnVerdict::Legacy);
        }
        assert_eq!(stray.unsettled_now(), 50, "one discharge per return");
    }

    /// Same-shape repeats through an unmarked tail wrapper accumulate
    /// stuck frames until the depth cap, then count legacy with
    /// untracked evidence (pre-fix doubling, honestly named) instead
    /// of suppressing silently forever.
    #[test]
    fn unmarked_tail_repeats_hit_depth_cap_and_count_legacy() {
        let mut thread = Thread::new();
        for _ in 0..10 {
            thread.entry(20, 1);
            thread.entry(21, 1);
            thread.ret(21);
        }
        // First call counted; calls 2-7 and call 8's wrapper suppress
        // under stuck frames; once the stack is full the rest counts
        // legacy with evidence.
        assert_eq!(thread.counted, 6, "legacy past the cap");
        assert_eq!(thread.suppressed, 14);
        assert_eq!(thread.untracked, 5);
        assert!(thread.state.is_some(), "stuck frames remain");
    }

    /// Production length-descriptor kind for a catalog function name
    /// (`0` when the function carries no length trailer), resolved
    /// through the frozen evidence table exactly like BPF does.
    fn kind_of(name: &str) -> u8 {
        let ordinal = (0..crate::MAX_DESCRIPTORS)
            .find(|index| pkcs11_module::function_name(*index as usize) == Some(name))
            .expect("the frozen catalog contains the function");
        crate::evidence_table::length_kind_for_descriptor(ordinal + 1).unwrap_or(0)
    }

    /// Fix6 live shape (Firefox `ff-keysize-nest` runs): the browser
    /// verifies through `C_VerifySignature*`, which has no length
    /// position, while softokn's inner `NSC_Verify*` carries the
    /// only signature-length trailer. Suppression is unconditional
    /// (count-once exact): the inner folds at the outer even
    /// cross-kind, its kind rides the suppressed frame as evidence
    /// and merges typed onto the counted outer frame, with no
    /// second application call.
    #[test]
    fn cross_kind_length_inner_suppresses_under_kindless_outer() {
        let outer_kind = kind_of("C_VerifySignature");
        let inner_kind = kind_of("C_Verify");
        assert_eq!(outer_kind, 0, "the outer carries no length");
        assert_eq!(
            inner_kind,
            crate::evidence_table::LENGTH_KIND_VSCALAR,
            "the inner carries the signature length"
        );
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, outer_kind);
        thread.entry_kind(21, 1, inner_kind);
        assert_eq!(thread.counted, 1, "one application call counts once");
        assert_eq!(thread.suppressed, 1, "cross-kind inner folds at the outer");
        assert_eq!(
            thread.state.as_ref().unwrap().frames[1].flags & NEST_KIND_MASK,
            (inner_kind as u32) << NEST_KIND_SHIFT,
            "the inner kind rides the suppressed frame as evidence"
        );
        assert_eq!(
            thread.state.as_ref().unwrap().frames[0].flags & NEST_KIND_MASK,
            0,
            "the kind reaches the outer frame at the inner pop, not at entry"
        );
        thread.ret(21);
        assert_eq!(
            thread.state.as_ref().unwrap().frames[0].flags & NEST_KIND_MASK,
            (inner_kind as u32) << NEST_KIND_SHIFT,
            "the outer kind survives the inner return"
        );
        thread.ret(20);
        assert_eq!(thread.completed(), &[20], "only the outer credits");
        assert!(thread.state.is_none(), "the row drains with the call");
    }

    /// Length relay target: a suppressed entry's fold target is the
    /// counted same-object outer's probed slot, at every depth, past
    /// interposed foreign-object frames and over suppressed
    /// same-object middles (the count lives on the bottom frame).
    /// An unknown object, an empty row, and an object with no live
    /// frame resolve to no target; dead frames never resolve.
    #[test]
    fn fold_target_names_the_counted_same_object_outer() {
        // Firefox shape: C_VerifySignature (counted) over NSC_Verify.
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, kind_of("C_VerifySignature"));
        thread.entry_kind(21, 1, kind_of("C_Verify"));
        assert_eq!(thread.suppressed, 1);
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.fold_target(cell(1, false)), 20, "the outer slot");
        assert_eq!(state.fold_target(cell(2, false)), NEST_NO_TARGET);
        assert_eq!(
            state.fold_target(SLOT_OBJECT_UNKNOWN),
            NEST_NO_TARGET,
            "unknown objects never fold"
        );
        assert_eq!(
            NestState::default().fold_target(cell(1, false)),
            NEST_NO_TARGET
        );
        // Every depth: the counted outer of object 9 sits above
        // `below` foreign frames, then a suppressed middle and the
        // suppressed inner fold to it.
        for below in 0..(NEST_DEPTH as u32 - 2) {
            let mut thread = Thread::new();
            for level in 0..below {
                thread.entry(100 + level, 50 + level);
            }
            thread.entry(30, 9);
            thread.entry(31, 9);
            assert_eq!(thread.suppressed, 1, "below {below}");
            let state = thread.state.as_ref().unwrap();
            assert_eq!(state.fold_target(cell(9, false)), 30, "below {below}");
            if below > 0 {
                assert_eq!(state.fold_target(cell(50, false)), 100, "below {below}");
            }
        }
        // The full row: the last frame resolves too.
        let mut thread = Thread::new();
        for level in 0..(NEST_DEPTH as u32 - 1) {
            thread.entry(100 + level, 50 + level);
        }
        thread.entry(40, 7);
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth as usize, NEST_DEPTH);
        assert_eq!(state.fold_target(cell(7, false)), 40, "frame 7");
        // Dead frames: after the outer returns, its object no longer
        // resolves.
        let mut thread = Thread::new();
        thread.entry(60, 3);
        thread.entry(61, 4);
        thread.ret(61);
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.fold_target(cell(4, false)), NEST_NO_TARGET, "popped");
        assert_eq!(state.fold_target(cell(3, false)), 60);
    }

    /// Kind transfer is first-nonzero-wins on the counted ancestor:
    /// a kindless outer under a SCELL suppressed middle keeps SCELL
    /// when a VSCALAR inner folds beneath it (the middle's own kind
    /// relays at its pop, ahead of the inner's at the hop below
    /// it), and a kinded outer is never overwritten by a different
    /// inner kind.
    #[test]
    fn inner_kind_merges_first_nonzero_onto_counted_ancestor() {
        let scell = crate::evidence_table::LENGTH_KIND_SCELL;
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, 0);
        thread.entry_kind(21, 1, scell);
        thread.entry_kind(22, 1, vscalar);
        assert_eq!(thread.counted, 1);
        assert_eq!(thread.suppressed, 2);
        thread.ret(22);
        thread.ret(21);
        assert_eq!(
            thread.state.as_ref().unwrap().frames[0].flags & NEST_KIND_MASK,
            (scell as u32) << NEST_KIND_SHIFT,
            "the first inner kind wins on the counted outer"
        );
        thread.ret(20);
        assert_eq!(thread.completed(), &[20]);

        let mut thread = Thread::new();
        thread.entry_kind(20, 1, vscalar);
        thread.entry_kind(21, 1, scell);
        assert_eq!(
            thread.state.as_ref().unwrap().frames[0].flags & NEST_KIND_MASK,
            (vscalar as u32) << NEST_KIND_SHIFT,
            "the outer's own kind is never overwritten"
        );
    }

    /// The cascade credits a counted tail only on a same-object
    /// return (the drain's rule): a foreign counted tail below a
    /// returning suppressed frame stays live instead of completing
    /// with the foreign verdict, and completes on its own return.
    #[test]
    fn cascade_does_not_credit_a_foreign_object_tail() {
        let mut thread = Thread::new();
        thread.entry(20, 2);
        thread.entry_tail(10, 1, true);
        thread.entry(21, 2);
        assert_eq!(thread.counted, 2);
        assert_eq!(thread.suppressed, 1);
        thread.ret(21);
        assert!(
            thread.completed().is_empty(),
            "the foreign tail must not complete on object 2's return"
        );
        assert_eq!(
            thread.state.as_ref().unwrap().depth,
            2,
            "the foreign tail frame stays live"
        );
        // The chain's one frame returns once more for the wrapper's
        // own return probe (a chained instance at the same frame).
        let state = thread.state.as_mut().unwrap();
        let chain_sp = state.frames[1].ret_sp;
        assert_eq!(
            state.on_return(10, chain_sp),
            NestReturnVerdict::Complete(10),
            "its own return completes it"
        );
    }

    /// Multi-part twin of the fix6 shape: `C_VerifySignatureFinal`
    /// (kindless) over `C_VerifyFinal` (VSCALAR) folds the inner too.
    #[test]
    fn cross_kind_final_inner_suppresses_under_kindless_final_outer() {
        let outer_kind = kind_of("C_VerifySignatureFinal");
        let inner_kind = kind_of("C_VerifyFinal");
        assert_eq!(outer_kind, 0, "the outer carries no length");
        assert_eq!(
            inner_kind,
            crate::evidence_table::LENGTH_KIND_VSCALAR,
            "the inner carries the signature length"
        );
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, outer_kind);
        thread.entry_kind(21, 1, inner_kind);
        assert_eq!(thread.counted, 1, "one application call counts once");
        assert_eq!(thread.suppressed, 1, "cross-kind inner folds at the outer");
        thread.ret(21);
        thread.ret(20);
        assert_eq!(thread.completed(), &[20], "only the outer credits");
        assert!(thread.state.is_none(), "the row drains with the call");
    }

    /// Same-kind pairs keep suppressing: a VSCALAR inner under a
    /// VSCALAR outer is redundant evidence (the outer carries its
    /// own length), so the feature's count-once promise stands.
    #[test]
    fn same_kind_length_inner_still_suppresses() {
        let kind = kind_of("C_Verify");
        assert_ne!(kind, 0, "the test needs a length endpoint");
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, kind);
        thread.entry_kind(21, 1, kind);
        assert_eq!(thread.counted, 1, "redundant inner still suppresses");
        assert_eq!(thread.suppressed, 1);
        thread.ret(21);
        thread.ret(20);
        assert_eq!(thread.completed(), &[20], "only the outer credits");
        assert!(thread.state.is_none());
    }

    /// A kindless inner under a length outer still suppresses: it
    /// carries no size evidence either way.
    #[test]
    fn kindless_inner_under_length_outer_still_suppresses() {
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, kind_of("C_Verify"));
        thread.entry_kind(21, 1, 0);
        assert_eq!(thread.counted, 1);
        assert_eq!(thread.suppressed, 1);
        thread.ret(21);
        thread.ret(20);
        assert_eq!(thread.completed(), &[20], "only the outer credits");
        assert!(thread.state.is_none());
    }

    /// Cross-kind inners suppress like any same-object inner and
    /// feed/discharge the breaker tally through their own returns.
    #[test]
    fn cross_kind_inner_suppresses_and_discharges_tally() {
        let mut state = NestState::default();
        assert_eq!(enter(&mut state, 20, 1, false, 0), NestEntryVerdict::Count);
        for _ in 0..5 {
            assert_eq!(
                enter(
                    &mut state,
                    21,
                    1,
                    false,
                    crate::evidence_table::LENGTH_KIND_VSCALAR
                ),
                NestEntryVerdict::Suppress
            );
            assert_eq!(state.unsettled_now(), 1, "suppressed entry feeds");
            assert_eq!(state.on_return(21, STACK_BASE), NestReturnVerdict::Silent);
            assert_eq!(state.unsettled_now(), 0, "its return discharges");
        }
        assert_eq!(
            state.on_return(20, STACK_BASE),
            NestReturnVerdict::Complete(20)
        );
        assert!(state.is_empty());
    }

    /// Interleaved shape under unconditional suppression: a
    /// foreign-object VSCALAR frame on top changes nothing — the
    /// cross-kind inner still folds at its kindless same-object
    /// outer (count-once is not top-frame-relative).
    #[test]
    fn cross_kind_inner_suppresses_under_kindless_same_object_ancestor() {
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, 0);
        thread.entry_kind(30, 2, vscalar);
        thread.entry_kind(21, 1, vscalar);
        assert_eq!(thread.counted, 2, "outer + foreign frame");
        assert_eq!(thread.suppressed, 1, "cross-kind inner folds");
        thread.ret(21);
        thread.ret(30);
        thread.ret(20);
        assert_eq!(thread.completed(), &[30, 20]);
        assert!(thread.state.is_none());
    }

    /// Twin: a same-object ancestor already carrying the inner's kind
    /// suppresses it even when the top frame is kindless (the kind
    /// evidence already rides that ancestor's row; counting again
    /// double-counts one application call).
    #[test]
    fn same_kind_inner_suppresses_under_kind_carrying_same_object_ancestor() {
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, vscalar);
        thread.entry_kind(21, 1, 0);
        thread.entry_kind(22, 1, vscalar);
        assert_eq!(thread.counted, 1);
        assert_eq!(
            thread.suppressed, 2,
            "inner suppressed under kinded ancestor"
        );
        thread.ret(22);
        thread.ret(21);
        thread.ret(20);
        assert_eq!(thread.completed(), &[20], "only the outer credits");
        assert!(thread.state.is_none());
    }

    /// Twin: a foreign-object frame between a kinded same-object
    /// outer and a same-kind inner does not resurrect the inner.
    #[test]
    fn same_kind_inner_suppresses_across_foreign_frame() {
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut thread = Thread::new();
        thread.entry_kind(20, 1, vscalar);
        thread.entry_kind(30, 2, 0);
        thread.entry_kind(21, 1, vscalar);
        assert_eq!(thread.counted, 2, "outer + foreign frame");
        assert_eq!(thread.suppressed, 1, "same-kind inner suppresses");
        thread.ret(21);
        thread.ret(30);
        thread.ret(20);
        assert_eq!(thread.completed(), &[30, 20]);
        assert!(thread.state.is_none());
    }

    /// Breaker drain with a tail-jump chain above the counted wrapper:
    /// the suppressed middle link never returns, so the completion
    /// record must key on the first returning suppressed frame above
    /// the wrapper (slot 22), not on the tail-marked neighbor (21).
    #[test]
    fn trip_drain_keys_record_on_first_returning_suppressed_frame() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry_tail(21, 1, true);
        thread.entry(22, 1);
        for slot in 30..35u32 {
            thread.entry(slot, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        for _ in 0..249 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 6, "one completion record plus five silencers");
        assert_eq!(state.frames[0], record(22, 20, STACK_BASE), "keyed on 22");
        for slot in (30..35u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.legacy_returns, 0, "inners leave on their silencers");
        thread.ret(22);
        assert_eq!(thread.completed(), &[20], "wrapper credited once at 22");
        thread.ret(22);
        assert_eq!(thread.completed(), &[20], "no second credit");
        assert!(thread.state.is_none(), "record consumed, row dies");
    }

    /// A second trip must preserve an already-retained completion
    /// record: the record is still owed its trigger return. The
    /// first trip's inners return (silently) before the second
    /// segment; the second drain keeps the record plus a silencer
    /// per live suppressed inner of the second segment, and the
    /// trigger's return — past those abandoned inners — completes
    /// the wrapper.
    #[test]
    fn second_trip_preserves_retained_completion_record() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        for _ in 0..249 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1);
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 1, "record retained");
        thread.entry(50, 2);
        for _ in 0..6 {
            thread.entry(51, 2);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        for _ in 0..250 {
            thread.entry(60, 2);
        }
        assert_eq!(thread.trips, 2, "second trip at net 256");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7, "the record and six silencers survive");
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "wrapper credited once");
        assert!(thread.state.is_none(), "abandoned silencers discarded");
        assert_eq!(
            thread.untracked, 499,
            "both trips name their entries; no gap when the record is kept"
        );
    }

    /// Kinded inner under a tail-marked same-object ancestor: the
    /// inner suppresses (unconditionally) and its return cascade
    /// completes the wrapper — no stranded tail frame suppressing
    /// later same-object traffic.
    #[test]
    fn kinded_inner_under_tail_ancestor_suppresses_and_completes_wrapper() {
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        assert_eq!(
            thread.state.as_ref().unwrap().frames[0].flags & NEST_KIND_MASK,
            0,
            "the tail outer is kindless"
        );
        thread.entry_kind(21, 1, vscalar);
        assert_eq!(thread.counted, 1, "only the wrapper counts");
        assert_eq!(
            thread.suppressed, 1,
            "cross-kind inner suppresses under tail"
        );
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "cascade completes the wrapper");
        assert!(thread.state.is_none(), "no stranded tail frame");
        // Later same-object traffic counts normally (nothing stuck).
        thread.entry(22, 1);
        thread.ret(22);
        assert_eq!(thread.counted, 2);
        assert_eq!(thread.completed(), &[20, 22]);
        assert!(thread.state.is_none());
    }

    /// Same-slot reentry at the trip: the tripped entry itself (and
    /// every depth-overflow entry before it) carries the trigger
    /// slot. Their (earlier, inner) returns must not consume the
    /// retained record: identity decides, so each lands legacy on its
    /// own START, and the record credits the wrapper exactly at the
    /// trigger's own return.
    #[test]
    fn trip_at_trigger_slot_keeps_the_record_for_its_own_return() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        // Overflow entries at the trigger slot itself; the 249th is
        // the 256th unpopped entry and trips at slot 21.
        for _ in 0..249 {
            thread.entry(21, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7, "the record plus six silencers");
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        thread.ret(21);
        assert_eq!(thread.completed(), &[] as &[u32], "no wrong credit");
        assert_eq!(thread.legacy_returns, 1, "tripped return lands legacy");
        for _ in 0..248 {
            thread.ret(21);
        }
        assert_eq!(thread.completed(), &[] as &[u32], "no wrong credit");
        assert_eq!(thread.legacy_returns, 249, "overflow returns land legacy");
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "credited at its own return");
        assert_eq!(thread.legacy_returns, 249);
        assert!(thread.state.is_none());
        assert_eq!(thread.untracked, 249, "248 overflow + tripped entry");
    }

    /// Retained-record twin: a first trip retains a completion
    /// record keyed on slot 21; a second trip whose tripping entry
    /// (and every overflow entry before it) carries slot 21 keeps
    /// the record, and none of those same-slot returns consumes it:
    /// only the trigger's own return credits the wrapper.
    #[test]
    fn second_trip_at_retained_trigger_slot_keeps_the_record() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        for _ in 0..249 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1);
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(
            thread.state.as_ref().unwrap().depth,
            1,
            "record retained, keyed on slot 21"
        );
        // Second segment on a foreign object; overflow entries at
        // slot 21 trip the breaker with the retained trigger slot.
        thread.entry(50, 2);
        for _ in 0..6 {
            thread.entry(51, 2);
        }
        for _ in 0..250 {
            thread.entry(21, 2);
        }
        assert_eq!(thread.trips, 2, "second trip at net 256, slot 21");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7, "the record plus six silencers");
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        for _ in 0..250 {
            thread.ret(21);
        }
        assert_eq!(thread.completed(), &[] as &[u32], "no wrong credit");
        assert_eq!(thread.legacy_returns, 250, "tripped + overflow returns");
        for _ in 0..6 {
            thread.ret(51);
        }
        thread.ret(50);
        assert_eq!(thread.legacy_returns, 251, "51s silent, 50 legacy");
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "credited at its own return");
        assert!(thread.state.is_none());
        assert_eq!(
            thread.untracked, 499,
            "both trips name their entries; no gap when the record is kept"
        );
    }

    /// Devin fix7-1: two live suppressed frames at the trigger slot
    /// (the implementation recursing into itself). The recursive
    /// inner return fires first; it must not complete the wrapper
    /// early with the wrong invocation. Identity: the record keys on
    /// the outer implementation's exact return, the recursive inner
    /// keeps its own silencer, so the inner return leaves silently
    /// and the wrapper completes exactly at the outer return.
    #[test]
    fn recursive_trigger_return_must_not_complete_wrapper_early() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.entry(21, 1);
        for slot in 30..35u32 {
            thread.entry(slot, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        for _ in 0..249 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7);
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        assert_eq!(state.frames[1], silencer(21, STACK_BASE - FRAME));
        for slot in (30..35u32).rev() {
            thread.ret(slot);
        }
        thread.ret(21);
        assert!(
            thread.completed().is_empty(),
            "the recursive inner return does not complete the wrapper"
        );
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "the outer return completes it");
        assert_eq!(thread.legacy_returns, 0, "every return matched exactly");
        assert_eq!(thread.untracked, 249, "248 overflow + tripped entry");
        assert!(thread.state.is_none());
    }

    /// Two fresh completion records in one drain, neither trigger
    /// duplicated: both are exact and both survive, beside a silencer
    /// per suppressed inner.
    #[test]
    fn two_fresh_records_no_duplicate_preserves_both() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.entry_tail(22, 2, true);
        thread.entry(23, 2);
        for slot in 30..34u32 {
            thread.entry(slot, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        for _ in 0..250 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 6, "two records plus four silencers");
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        assert_eq!(state.frames[1], record(23, 22, STACK_BASE - FRAME));
        assert_eq!(thread.untracked, 250, "249 overflow + tripped entry");
        for slot in [33, 32, 31, 30] {
            thread.ret(slot);
        }
        assert_eq!(thread.legacy_returns, 0, "inners leave on their silencers");
        thread.ret(23);
        assert_eq!(thread.completed(), &[22], "the upper wrapper credits");
        thread.ret(21);
        assert_eq!(
            thread.completed(),
            &[22, 20],
            "each wrapper credits at its own trigger return"
        );
        assert!(thread.state.is_none());
    }

    /// Duplicate at the first fresh trigger after a second record
    /// was emitted: the duplicate keeps its own silencer, so its
    /// return leaves silently, and both wrappers credit at their own
    /// trigger returns. No record is dropped and no gap is filed.
    #[test]
    fn duplicate_after_intervening_emit_keeps_a_silencer_and_both_records() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.entry_tail(22, 2, true);
        thread.entry(23, 2);
        thread.entry(21, 1);
        for slot in 30..33u32 {
            thread.entry(slot, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        for _ in 0..250 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 6, "two records plus four silencers");
        assert_eq!(state.frames[2], silencer(21, STACK_BASE - 2 * FRAME));
        assert_eq!(thread.untracked, 250, "249 overflow + tripped entry");
        for slot in [32, 31, 30, 21] {
            thread.ret(slot);
        }
        assert_eq!(
            thread.legacy_returns, 0,
            "fillers and the duplicate, silent"
        );
        thread.ret(23);
        thread.ret(21);
        assert_eq!(
            thread.completed(),
            &[22, 20],
            "each wrapper credits at its own trigger return"
        );
        assert!(thread.state.is_none());
    }

    /// Sole retained record plus a duplicate at its trigger entered
    /// after the first drain: the second drain keeps the record and
    /// a silencer for the duplicate, so the duplicate's return
    /// leaves silently and only the trigger's own return credits the
    /// wrapper. No gap is filed.
    #[test]
    fn retained_record_with_a_later_duplicate_credits_only_its_own_return() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        for _ in 0..249 {
            thread.entry(40, 1);
        }
        assert_eq!(thread.trips, 1);
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 1, "record retained");
        thread.entry(50, 1);
        thread.entry(21, 1);
        for _ in 0..5 {
            thread.entry(51, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        for _ in 0..250 {
            thread.entry(60, 1);
        }
        assert_eq!(thread.trips, 2, "second trip at net 256");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 7, "the record, the duplicate and five inners");
        assert_eq!(state.frames[0], record(21, 20, STACK_BASE));
        assert_eq!(state.frames[1].flags, NEST_DRAINED | NEST_SILENT);
        assert_eq!(state.frames[1].slot, 21, "the duplicate's silencer");
        assert_eq!(
            thread.untracked, 499,
            "both trips name their entries; no gap when the record is kept"
        );
        for slot in [51, 51, 51, 51, 51, 21, 50] {
            thread.ret(slot);
        }
        assert!(thread.completed().is_empty(), "no wrong credit");
        assert_eq!(thread.legacy_returns, 1, "only the counted 50 runs legacy");
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "credited at its own return");
        assert!(thread.state.is_none());
    }

    /// A drained or live frame for direct-state drain tests.
    fn frame(slot: u32, object: u32, flags: u32, ret_sp: u32) -> NestFrame {
        NestFrame {
            slot,
            object,
            flags,
            ret_sp,
        }
    }

    /// A completion record keyed on `(slot, ret_sp)` crediting `credit`.
    fn record(slot: u32, credit: u32, ret_sp: u32) -> NestFrame {
        frame(
            slot,
            0,
            NEST_DRAINED | (credit << NEST_CREDIT_SHIFT),
            ret_sp,
        )
    }

    /// A silencer keyed on `(slot, ret_sp)`.
    fn silencer(slot: u32, ret_sp: u32) -> NestFrame {
        frame(slot, 0, NEST_DRAINED | NEST_SILENT, ret_sp)
    }

    /// A row holding exactly `frames` (bottom first).
    fn row(frames: &[NestFrame]) -> NestState {
        let mut state = NestState::default();
        for (index, frame) in frames.iter().enumerate() {
            state.frames[index] = *frame;
        }
        state.depth = frames.len() as u32;
        state
    }

    /// The live prefix of a row.
    fn live(state: &NestState) -> &[NestFrame] {
        &state.frames[..state.depth as usize]
    }

    /// Two retained records plus a recursive duplicate at the top
    /// record's trigger slot (direct drain state). Identity, not
    /// slot, decides: the duplicate keeps a silencer for its own
    /// return, and each wrapper credits exactly at its own trigger
    /// return — no candidate is selected, dropped or exposed.
    #[test]
    fn retained_two_records_duplicate_at_top_trigger_credits_each_at_its_own_return() {
        let mut state = row(&[
            record(21, 20, 1000),
            record(31, 30, 900),
            frame(40, 2, 0, 800),
            frame(31, 2, NEST_SUPPRESSED, 700),
        ]);
        state.drain();
        assert_eq!(
            live(&state),
            &[record(21, 20, 1000), record(31, 30, 900), silencer(31, 700)]
        );
        assert_eq!(
            state.on_return(31, 700),
            NestReturnVerdict::Silent,
            "the duplicate"
        );
        assert_eq!(
            state.on_return(40, 800),
            NestReturnVerdict::Legacy,
            "own START"
        );
        assert_eq!(state.on_return(31, 900), NestReturnVerdict::Complete(30));
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());
    }

    /// Duplicate at the bottom record's trigger slot (direct drain
    /// state): the duplicate's exact silencer absorbs its return, so
    /// it never reaches either record; both wrappers credit at their
    /// own trigger returns.
    #[test]
    fn retained_two_records_duplicate_at_bottom_trigger_credits_each_at_its_own_return() {
        let mut state = row(&[
            record(21, 20, 1000),
            record(31, 30, 900),
            frame(40, 1, 0, 800),
            frame(21, 1, NEST_SUPPRESSED, 700),
        ]);
        state.drain();
        assert_eq!(
            live(&state),
            &[record(21, 20, 1000), record(31, 30, 900), silencer(21, 700)]
        );
        assert_eq!(
            state.on_return(21, 700),
            NestReturnVerdict::Silent,
            "the duplicate"
        );
        assert_eq!(state.on_return(40, 800), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(31, 900), NestReturnVerdict::Complete(30));
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());
    }

    /// A counted foreign-object jump target ends the pending wrapper
    /// (direct drain state): the counted tail wrapper 20 (object 1)
    /// jumps into 30 (object 2, counted), and 21 (object 1) runs
    /// inside 30. 21 is not 20's jump target, so the drain keeps a
    /// silencer for it, never a record crediting 20 at 21's return;
    /// 20's START stays an orphan (disclosed, never a wrong credit).
    #[test]
    fn counted_foreign_jump_target_ends_the_pending_wrapper() {
        let mut state = row(&[
            frame(20, 1, NEST_TAIL, 1000),
            frame(30, 2, 0, 1000),
            frame(21, 1, NEST_SUPPRESSED, 936),
        ]);
        state.drain();
        assert_eq!(live(&state), &[silencer(21, 936)]);
        assert_eq!(state.on_return(21, 936), NestReturnVerdict::Silent);
        assert_eq!(
            state.on_return(30, 1000),
            NestReturnVerdict::Legacy,
            "the counted target returns on its own START"
        );
        assert!(state.is_empty());
    }

    /// A suppressed tail link of another object ends the pending
    /// wrapper (direct drain state): under the counted 10 (object 2),
    /// the counted tail wrapper 20 (object 1) jumps into 30, a
    /// suppressed object-2 tail link, which jumps into 21 (object 1).
    /// The chain left object 1 at 30, so 21 is not 20's own target:
    /// silencer only, no record crossing the foreign link.
    #[test]
    fn foreign_suppressed_tail_link_ends_the_pending_wrapper() {
        let mut state = row(&[
            frame(10, 2, 0, 1064),
            frame(20, 1, NEST_TAIL, 1000),
            frame(30, 2, NEST_SUPPRESSED | NEST_TAIL, 1000),
            frame(21, 1, NEST_SUPPRESSED, 1000),
        ]);
        state.drain();
        assert_eq!(live(&state), &[silencer(21, 1000)]);
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Silent);
        assert!(state.is_empty());
    }

    /// A drained entry is a barrier for the pending wrapper (direct
    /// drain state). Reachable rows never put a drained entry above a
    /// live frame (only a drain creates drained entries, and it emits
    /// them as the row's prefix before any later push), so this row
    /// is out of the invariant: it pins the fail-closed choice that no
    /// record is keyed across a drained entry.
    #[test]
    fn drained_entry_ends_the_pending_wrapper_fail_closed() {
        let mut state = row(&[
            frame(20, 1, NEST_TAIL, 1000),
            silencer(40, 1000),
            frame(21, 1, NEST_SUPPRESSED, 936),
        ]);
        state.drain();
        assert_eq!(live(&state), &[silencer(40, 1000), silencer(21, 936)]);
    }

    /// Two records keyed on the same trigger slot at different
    /// invocations plus a third same-slot invocation: three distinct
    /// identities, three exact outcomes, in LIFO order.
    #[test]
    fn same_slot_records_and_duplicate_resolve_by_identity() {
        let mut state = row(&[
            record(21, 20, 1000),
            record(21, 30, 900),
            frame(21, 1, NEST_SUPPRESSED, 800),
        ]);
        state.drain();
        assert_eq!(
            live(&state),
            &[record(21, 20, 1000), record(21, 30, 900), silencer(21, 800)]
        );
        assert_eq!(state.on_return(21, 800), NestReturnVerdict::Silent);
        assert_eq!(state.on_return(21, 900), NestReturnVerdict::Complete(30));
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());
    }

    /// Ember fix9 B1 / DS fix9 1 / Devin fix9 F1 shape B (compound
    /// exposure), direct drain state: the old single trigger
    /// register dropped record 31 on the first duplicate and then
    /// forgot record 21, so the 21 duplicate's return credited
    /// wrapper 20. With exact identities nothing is dropped to expose
    /// anything: each duplicate keeps a silencer and each wrapper
    /// credits only at its own trigger return.
    #[test]
    fn compound_duplicates_never_expose_a_record() {
        let mut state = row(&[
            record(21, 20, 1000),
            record(31, 30, 900),
            frame(40, 2, 0, 800),
            frame(31, 2, NEST_SUPPRESSED, 700),
            frame(50, 1, 0, 600),
            frame(21, 1, NEST_SUPPRESSED, 500),
        ]);
        state.drain();
        assert_eq!(
            live(&state),
            &[
                record(21, 20, 1000),
                record(31, 30, 900),
                silencer(31, 700),
                silencer(21, 500),
            ]
        );
        assert_eq!(
            state.on_return(21, 500),
            NestReturnVerdict::Silent,
            "dup of 21"
        );
        assert_eq!(state.on_return(50, 600), NestReturnVerdict::Legacy);
        assert_eq!(
            state.on_return(31, 700),
            NestReturnVerdict::Silent,
            "dup of 31"
        );
        assert_eq!(state.on_return(40, 800), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(31, 900), NestReturnVerdict::Complete(30));
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());
    }

    /// Savant fix9 1 minimal shape, with the duplicates untracked
    /// (no silencer: depth-overflow or tripped invocations at the
    /// record slots): a same-slot return of another invocation at a
    /// record on top lands legacy and leaves the record for its own
    /// return; a different-slot return lands legacy by mismatch.
    #[test]
    fn untracked_same_slot_returns_never_consume_a_record() {
        let mut state = row(&[record(21, 20, 1000), record(31, 30, 900)]);
        assert_eq!(state.on_return(31, 600), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(21, 550), NestReturnVerdict::Legacy);
        assert_eq!(live(&state), &[record(21, 20, 1000), record(31, 30, 900)]);
        assert_eq!(state.on_return(31, 900), NestReturnVerdict::Complete(30));
        assert_eq!(state.on_return(21, 700), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());
    }

    /// A same-slot return of another invocation at a silencer on top
    /// lands legacy and leaves the silencer for its own return.
    #[test]
    fn untracked_same_slot_returns_never_consume_a_silencer() {
        let mut state = row(&[silencer(21, 1000)]);
        assert_eq!(state.on_return(21, 900), NestReturnVerdict::Legacy);
        assert_eq!(live(&state), &[silencer(21, 1000)]);
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Silent);
        assert!(state.is_empty());
    }

    /// Dead entries: a return shallower than the top entry proves
    /// that entry's invocation ended without its return firing, so
    /// it is discarded (a record's wrapper orphans, never credited)
    /// before the return is matched, live frame or drained alike;
    /// discards stop at the first entry that is not deeper, which
    /// shields everything below it. Pending skips die with the
    /// discarded entry.
    #[test]
    fn dead_entries_are_discarded_never_credited() {
        let mut state = row(&[record(21, 20, 1000), record(22, 30, 900), silencer(31, 800)]);
        assert_eq!(state.on_return(22, 950), NestReturnVerdict::Legacy);
        assert_eq!(live(&state), &[record(21, 20, 1000)], "900 and 800 ended");
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());

        let mut skipped = silencer(31, 900);
        skipped.flags += 2 * NEST_SKIP_ONE;
        let mut state = row(&[record(21, 20, 1000), skipped]);
        state.unsettled = 5;
        assert_eq!(state.on_return(40, 1100), NestReturnVerdict::Legacy);
        assert!(state.is_empty(), "every drained entry ended");
        assert_eq!(state.tally(), 5, "dead discards discharge nothing");

        // Live frames deeper than the return ended too: a stale
        // suppressed frame never silences a shallower return, and a
        // stale counted frame never completes it.
        let mut state = row(&[
            frame(30, 1, 0, 1100),
            frame(31, 1, NEST_SUPPRESSED, 900),
            frame(40, 2, 0, 800),
        ]);
        assert_eq!(state.on_return(30, 1100), NestReturnVerdict::Complete(30));
        assert!(state.is_empty(), "both deeper frames ended");

        // An entry that is not deeper shields the entries below it.
        let mut state = row(&[silencer(31, 1100), frame(40, 1, 0, 1100)]);
        assert_eq!(state.on_return(41, 1100), NestReturnVerdict::Legacy);
        assert_eq!(live(&state), &[silencer(31, 1100), frame(40, 1, 0, 1100)]);
    }

    /// A later invocation reusing a dead trigger's frame and slot
    /// pushes its own frame above the record, so its return pops its
    /// own frame, never the record.
    #[test]
    fn later_invocation_at_a_reused_frame_pops_its_own_frame() {
        let mut state = row(&[record(21, 20, 1000)]);
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Count
        );
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(21));
        assert_eq!(live(&state), &[record(21, 20, 1000)]);
    }

    /// Abandonment and frame reuse, live folded tail (no trip): the
    /// wrapper's chain under a full row ends without returns, and a
    /// later call reuses its frame. A call of another object there
    /// lands legacy at its own return; a call at the folded target's
    /// slot is not folded again (one returning target per frame) but
    /// untracked with a skip, so its return lands legacy too.
    /// Neither completes the abandoned wrapper; a shallower return
    /// then discards the dead frame (the wrapper's `START` orphans
    /// with its ended invocation).
    #[test]
    fn reused_frame_never_completes_an_abandoned_folded_wrapper() {
        let mut thread = Thread::new();
        for slot in 30..37u32 {
            thread.entry(slot, slot);
        }
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        let folded_sp = thread.state.as_ref().unwrap().frames[7].ret_sp;
        thread.abandon(1);
        thread.entry(50, 50);
        assert_eq!(
            thread.calls.last().unwrap().1,
            folded_sp,
            "the frame is reused"
        );
        assert_eq!(thread.untracked, 1);
        thread.ret(50);
        assert_eq!(thread.legacy_returns, 1, "its own START");
        thread.entry(21, 1);
        assert_eq!(thread.suppressed, 1, "only the original target folded");
        assert_eq!(thread.untracked, 2);
        let top = thread.state.as_ref().unwrap().frames[7];
        assert_eq!(
            top.flags & NEST_SKIP_MASK,
            NEST_SKIP_ONE,
            "one skip at the folded frame"
        );
        thread.ret(21);
        assert_eq!(thread.legacy_returns, 2, "its own START");
        assert!(
            thread.completed().is_empty(),
            "the reused frame never completes 20"
        );
        assert_eq!(
            thread.state.as_ref().unwrap().frames[7].flags & NEST_SKIP_MASK,
            0,
            "the skip is spent"
        );
        thread.ret(36);
        assert_eq!(
            thread.completed(),
            &[36],
            "the dead frame is discarded first"
        );
        assert_eq!(thread.state.as_ref().unwrap().depth, 6);
    }

    /// The same two invocation shapes against a drained folded-target
    /// record under a full row: neither the foreign call nor the
    /// same-slot call at the reused frame consumes the record; only
    /// its own return (a sibling chain's, if the frame was not
    /// abandoned) does.
    #[test]
    fn reused_frame_never_consumes_a_drained_folded_record() {
        let mut entries: Vec<NestFrame> =
            (0..7u32).map(|i| silencer(40 + i, 2000 - 64 * i)).collect();
        entries.push(record(21, 20, 1000));
        let mut state = row(&entries);
        assert_eq!(
            state.on_entry(50, cell(50, false), 0, 1000),
            NestEntryVerdict::Untracked
        );
        assert_eq!(state.on_return(50, 1000), NestReturnVerdict::Legacy);
        assert_eq!(state.frames[7], record(21, 20, 1000), "untouched");
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Untracked
        );
        let mut skipped = record(21, 20, 1000);
        skipped.flags += NEST_SKIP_ONE;
        assert_eq!(state.frames[7], skipped);
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Legacy);
        assert_eq!(state.frames[7], record(21, 20, 1000), "the skip is spent");
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert_eq!(state.depth, 7);
    }

    /// A tripping entry at a retained record's own identity (the
    /// record's invocation abandoned, its frame and slot reused, a
    /// same-object live ancestor making the entry nested): the drain
    /// keeps the record and registers the tripped entry's skip, so
    /// its return lands legacy on its own `START`, never crediting
    /// the record's wrapper. A deeper stale frame above the record
    /// is discarded at the entry instead, so a reusing entry pushes
    /// its own frame.
    #[test]
    fn tripped_entry_at_a_record_identity_never_consumes_it() {
        let mut state = row(&[frame(10, 1, 0, 1100), record(21, 20, 1000)]);
        state.unsettled = NEST_UNSETTLED_TRIP - 1;
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Tripped
        );
        state.drain_tripped(21, 1000);
        let mut skipped = record(21, 20, 1000);
        skipped.flags += NEST_SKIP_ONE;
        assert_eq!(live(&state), &[skipped], "the counted ancestor drops");
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Legacy);
        assert_eq!(live(&state), &[record(21, 20, 1000)]);
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));

        let mut state = row(&[record(21, 20, 1000), frame(22, 1, 0, 900)]);
        state.unsettled = NEST_UNSETTLED_TRIP - 1;
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Count
        );
        assert_eq!(live(&state), &[record(21, 20, 1000), frame(21, 1, 0, 1000)]);
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(21));
        assert_eq!(live(&state), &[record(21, 20, 1000)]);
    }

    /// Thread-harness twin of
    /// `tripped_entry_at_a_record_identity_never_consumes_it`:
    /// `Thread::entry_full` must file the tripped entry's skip exactly
    /// as the BPF wrapper does (`drain_tripped`), or a trip at a
    /// retained record's identity would complete the record's wrapper
    /// instead of landing legacy. The stack and row are positioned
    /// directly (a 255-feed flood cannot end at a retained identity:
    /// every feed nests deeper), but the trip itself runs through
    /// `entry_full` and the return through `ret`.
    #[test]
    fn thread_trip_at_a_retained_record_files_the_tripped_skip() {
        let mut thread = Thread::new();
        // One live call at 1064, so the next entry observes 1000.
        thread.calls.push((99, 1064, false));
        // A counted ancestor plus a retained record, one feed short
        // of the trip.
        let mut state = row(&[frame(10, 1, 0, 1100), record(21, 20, 1000)]);
        state.unsettled = NEST_UNSETTLED_TRIP - 1;
        thread.state = Some(state);
        thread.entry_full(21, 1, false, 0);
        assert_eq!(thread.trips, 1, "the 256th unpopped entry trips");
        assert_eq!(thread.counted, 1, "the tripped entry counts");
        assert_eq!(thread.untracked, 1, "the tripped entry is untracked");
        let mut skipped = record(21, 20, 1000);
        skipped.flags += NEST_SKIP_ONE;
        assert_eq!(
            live(thread.state.as_ref().unwrap()),
            &[skipped],
            "the drain keeps the record with the tripped skip"
        );
        thread.ret(21);
        assert_eq!(
            thread.legacy_returns, 1,
            "the tripped entry's return lands legacy"
        );
        assert_eq!(thread.completed(), &[], "no wrapper is credited");
        assert_eq!(
            live(thread.state.as_ref().unwrap()),
            &[record(21, 20, 1000)],
            "the skip is spent"
        );
    }

    /// A folded target that tail-calls another object's slot in its
    /// own frame: the foreign target cannot push (full row) and is
    /// untracked; its return — at the folded frame's stack pointer,
    /// but another slot — lands legacy on its own `START`. The folded
    /// target's own return then completes the wrapper.
    #[test]
    fn foreign_tail_call_from_a_folded_target_never_completes_the_wrapper() {
        let mut thread = Thread::new();
        for slot in 30..37u32 {
            thread.entry(slot, slot);
        }
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        let mut state = thread.state.take().unwrap();
        let sp = state.frames[7].ret_sp;
        assert_eq!(
            state.on_entry(22, cell(2, false), 0, sp),
            NestEntryVerdict::Untracked
        );
        assert_eq!(
            state.frames[7].flags & NEST_SKIP_MASK,
            0,
            "another slot owes no skip"
        );
        assert_eq!(state.on_return(22, sp), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(21, sp), NestReturnVerdict::Complete(20));
        assert_eq!(state.depth, 7);
    }

    /// A drain that drops a counted frame keeps its return off the
    /// retained same-identity entry just below it (an older
    /// invocation of the same frame): the drop carries one skip, plus
    /// the frame's own pending skips. The counted frame's return then
    /// lands legacy on its own `START`, never silent.
    #[test]
    fn dropped_counted_frame_owes_its_return_to_the_entry_below() {
        let mut counted = frame(2, 1, 0, 1000);
        counted.flags += NEST_SKIP_ONE;
        let mut state = row(&[
            silencer(2, 1000),
            counted,
            frame(3, 1, NEST_SUPPRESSED, 900),
        ]);
        state.unsettled = NEST_UNSETTLED_TRIP - 1;
        assert_eq!(
            state.on_entry(4, cell(1, false), 0, 800),
            NestEntryVerdict::Tripped
        );
        state.drain_tripped(4, 800);
        let mut owed = silencer(2, 1000);
        owed.flags += 2 * NEST_SKIP_ONE;
        assert_eq!(live(&state), &[owed, silencer(3, 900)]);
        assert_eq!(state.on_return(4, 800), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(3, 900), NestReturnVerdict::Silent);
        assert_eq!(
            state.on_return(2, 1000),
            NestReturnVerdict::Legacy,
            "the skip's invocation"
        );
        assert_eq!(
            state.on_return(2, 1000),
            NestReturnVerdict::Legacy,
            "the counted frame"
        );
        assert_eq!(
            state.on_return(2, 1000),
            NestReturnVerdict::Silent,
            "the silencer's own"
        );
        assert!(state.is_empty());

        // Another identity below owes nothing: another frame, or the
        // same frame under another slot.
        let mut state = row(&[silencer(2, 1100), frame(2, 1, 0, 1000)]);
        state.drain();
        assert_eq!(live(&state), &[silencer(2, 1100)]);
        let mut state = row(&[silencer(5, 1000), frame(2, 1, 0, 1000)]);
        state.drain();
        assert_eq!(live(&state), &[silencer(5, 1000)]);
        assert_eq!(state.on_return(2, 1000), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(5, 1000), NestReturnVerdict::Silent);
        assert!(state.is_empty());
    }

    /// An owed count past the skip capacity poisons the entry below
    /// even while it holds no skips: from then on no return consumes
    /// it (each lands legacy), whatever its skip field says.
    #[test]
    fn owe_overflow_poisons_an_entry_with_no_skips() {
        let mut counted = frame(2, 1, 0, 1000);
        counted.flags |= NEST_SKIP_MASK;
        let mut state = row(&[silencer(2, 1000), counted]);
        state.drain();
        let mut poisoned = silencer(2, 1000);
        poisoned.flags |= NEST_POISONED;
        assert_eq!(live(&state), &[poisoned]);
        for _ in 0..3 {
            assert_eq!(state.on_return(2, 1000), NestReturnVerdict::Legacy);
            assert_eq!(state.depth, 1, "never consumed");
        }
        // Twin: one owed return within capacity is a skip, then the
        // silencer's own return consumes it.
        let mut state = row(&[silencer(2, 1000), frame(2, 1, 0, 1000)]);
        state.drain();
        assert_eq!(state.on_return(2, 1000), NestReturnVerdict::Legacy);
        assert_eq!(state.on_return(2, 1000), NestReturnVerdict::Silent);
        assert!(state.is_empty());
    }

    /// A poisoned tail frame at the cap never folds a jump target: its
    /// return identity could no longer be honoured, so the target
    /// stays an untracked call that keeps its own `START`. Twin: the
    /// same frame unpoisoned folds it.
    #[test]
    fn poisoned_tail_frame_never_folds_a_target() {
        let mut entries: Vec<NestFrame> = (0..7u32)
            .map(|i| frame(40 + i, 9, 0, 2000 - 64 * i))
            .collect();
        let mut wrapper = frame(20, 1, NEST_TAIL, 1000);
        wrapper.flags |= NEST_POISONED;
        entries.push(wrapper);
        let mut state = row(&entries);
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Untracked
        );
        assert_eq!(state.frames[7].flags, wrapper.flags, "no fold, no skip");
        entries[7] = frame(20, 1, NEST_TAIL, 1000);
        let mut state = row(&entries);
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Suppress
        );
        assert_eq!(
            state.frames[7].flags,
            NEST_TAIL | NEST_FOLDED | (21 << NEST_CREDIT_SHIFT)
        );
    }

    /// A folded tail frame keeps the skips of the target's extra
    /// same-frame invocations through a drain: the record it becomes
    /// lets those returns pass legacy and credits the wrapper only at
    /// the target's own (last) return.
    #[test]
    fn drain_carries_skips_from_a_folded_top() {
        let mut entries: Vec<NestFrame> = (0..7u32)
            .map(|i| frame(40 + i, 9, 0, 2000 - 64 * i))
            .collect();
        entries.push(frame(20, 1, NEST_TAIL, 1000));
        let mut state = row(&entries);
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Suppress,
            "the target folds"
        );
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Untracked,
            "a second target at the folded frame"
        );
        assert_eq!(state.frames[7].flags & NEST_SKIP_MASK, NEST_SKIP_ONE);
        state.unsettled = NEST_UNSETTLED_TRIP - 1;
        assert_eq!(
            state.on_entry(60, cell(1, false), 0, 900),
            NestEntryVerdict::Tripped
        );
        state.drain_tripped(60, 900);
        let mut kept = record(21, 20, 1000);
        kept.flags += NEST_SKIP_ONE;
        assert_eq!(live(&state), &[kept]);
        assert_eq!(state.on_return(60, 900), NestReturnVerdict::Legacy);
        assert_eq!(
            state.on_return(21, 1000),
            NestReturnVerdict::Legacy,
            "the second target's"
        );
        assert_eq!(
            state.on_return(21, 1000),
            NestReturnVerdict::Complete(20),
            "the folded target's own credits the wrapper"
        );
        assert!(state.is_empty());
    }

    /// Live and converted entries keep their skips through a drain:
    /// a same-identity overflow under a full row skips the live
    /// suppressed top, and the silencer the drain makes of it still
    /// owes that skip.
    #[test]
    fn drain_carries_skips_onto_converted_entries() {
        let mut entries: Vec<NestFrame> = (0..7u32)
            .map(|i| frame(40 + i, 9, 0, 2000 - 64 * i))
            .collect();
        entries[0] = frame(10, 1, 0, 2000);
        entries.push(frame(21, 1, NEST_SUPPRESSED, 1000));
        let mut state = row(&entries);
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Untracked
        );
        assert_eq!(state.frames[7].flags & NEST_SKIP_MASK, NEST_SKIP_ONE);
        state.unsettled = NEST_UNSETTLED_TRIP - 1;
        assert_eq!(
            state.on_entry(60, cell(1, false), 0, 900),
            NestEntryVerdict::Tripped
        );
        state.drain_tripped(60, 900);
        let mut owed = silencer(21, 1000);
        owed.flags += NEST_SKIP_ONE;
        assert_eq!(live(&state), &[owed]);
        assert_eq!(state.on_return(60, 900), NestReturnVerdict::Legacy);
        assert_eq!(
            state.on_return(21, 1000),
            NestReturnVerdict::Legacy,
            "the overflow's"
        );
        assert_eq!(
            state.on_return(21, 1000),
            NestReturnVerdict::Silent,
            "the suppressed own"
        );
        assert!(state.is_empty());
    }

    /// Past the skip capacity the entry is poisoned instead: no
    /// return consumes it any more (each lands legacy), and a
    /// shallower return discards it like any dead entry.
    #[test]
    fn skip_overflow_poisons_the_entry() {
        let mut entries: Vec<NestFrame> = (0..7u32)
            .map(|i| frame(40 + i, 9, 0, 2000 - 64 * i))
            .collect();
        let mut full = record(21, 20, 1000);
        full.flags |= NEST_SKIP_MASK;
        entries.push(full);
        let mut state = row(&entries);
        assert_eq!(
            state.on_entry(21, cell(1, false), 0, 1000),
            NestEntryVerdict::Untracked
        );
        assert_eq!(state.frames[7].flags, full.flags | NEST_POISONED);
        for _ in 0..3 {
            assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Legacy);
            assert_eq!(state.depth, 8, "never consumed");
        }
        assert_eq!(
            state.on_return(46, 2000 - 64 * 6),
            NestReturnVerdict::Complete(46)
        );
        assert_eq!(state.depth, 6, "discarded as dead, then 46 pops");
    }

    /// An entry discards every tracked entry strictly deeper than its
    /// own frame before deciding: a stale same-object frame of an
    /// ended invocation no longer suppresses a later call.
    #[test]
    fn entry_discards_dead_frames_before_deciding() {
        let mut state = row(&[frame(20, 2, 0, 1000), frame(11, 1, 0, 900)]);
        assert_eq!(
            state.on_entry(12, cell(1, false), 0, 950),
            NestEntryVerdict::Count
        );
        assert_eq!(live(&state), &[frame(20, 2, 0, 1000), frame(12, 1, 0, 950)]);
        // The same frame is not deeper: a sibling at 900 still nests.
        let mut state = row(&[frame(20, 2, 0, 1000), frame(11, 1, 0, 900)]);
        assert_eq!(
            state.on_entry(12, cell(1, false), 0, 900),
            NestEntryVerdict::Suppress
        );
    }

    /// Depth-overflow same-slot recursion: the ninth entry at the
    /// tracked top slot cannot push. Its return observes a deeper
    /// stack pointer than the top frame's, so it lands legacy by
    /// identity without popping (no skip needed), and every tracked
    /// frame then pairs exactly.
    #[test]
    fn overflow_same_slot_as_tracked_top_lands_legacy_by_identity() {
        let mut thread = Thread::new();
        thread.entry(21, 1);
        for _ in 0..7 {
            thread.entry(21, 1);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        assert_eq!(thread.trips, 0);
        thread.entry(21, 1);
        assert_eq!(thread.trips, 0, "a deeper overflow never trips here");
        assert_eq!(
            thread.state.as_ref().unwrap().frames[7].flags & NEST_SKIP_MASK,
            0,
            "a deeper overflow registers no skip"
        );
        assert_eq!(
            thread.state.as_ref().unwrap().depth,
            8,
            "no frame pushed or popped by the overflow entry"
        );
        assert_eq!(thread.untracked, 1, "the overflow entry's counted gap");
        thread.ret(21);
        assert_eq!(
            thread.legacy_returns, 1,
            "the untracked return leaves the tracked top frame"
        );
        assert_eq!(
            thread.state.as_ref().unwrap().depth,
            8,
            "the overflow return consumed no tracked frame"
        );
        for _ in 0..7 {
            thread.ret(21);
        }
        assert!(
            thread.completed().is_empty(),
            "suppressed frames pop silent"
        );
        thread.ret(21);
        assert_eq!(
            thread.completed(),
            &[21],
            "the counted frame completes at its own return"
        );
        assert!(thread.state.is_none());
    }

    /// Depth-overflow against a non-top tracked slot is exact
    /// without a skip: the top slot differs, so the untracked
    /// return is legacy by mismatch and the frame below it is
    /// untouched.
    #[test]
    fn overflow_against_non_top_slot_is_exact_by_mismatch() {
        let mut thread = Thread::new();
        thread.entry(21, 1);
        thread.entry(22, 2);
        thread.entry(23, 1);
        for slot in 24..28u32 {
            thread.entry(slot, 2 + slot);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 7);
        thread.entry(28, 9);
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        thread.entry(21, 1);
        assert_eq!(thread.trips, 0);
        assert_eq!(thread.untracked, 1, "the overflow entry's counted gap");
        thread.ret(21);
        assert_eq!(thread.legacy_returns, 1, "mismatch lands legacy");
        assert_eq!(thread.state.as_ref().unwrap().depth, 8, "nothing popped");
        for slot in (22..29u32).rev() {
            if slot == 21 {
                continue;
            }
            thread.ret(slot);
        }
        thread.ret(23);
        thread.ret(22);
        thread.ret(21);
        assert_eq!(thread.completed(), &[28, 27, 26, 25, 24, 22, 21]);
    }

    /// A drain while a deeper same-slot overflow invocation is
    /// pending keeps the record keyed on the top frame's identity:
    /// the still-owed untracked return at that slot is another
    /// invocation, so it lands legacy on identity, and the record
    /// credits the wrapper at the trigger's own return.
    #[test]
    fn drain_with_pending_deeper_overflow_keeps_the_record_for_its_own_return() {
        let mut thread = Thread::new();
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        thread.entry_tail(40, 2, true);
        thread.entry(41, 2);
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        thread.entry(41, 2);
        assert_eq!(thread.trips, 0, "the deeper overflow never trips");
        assert_eq!(
            thread.state.as_ref().unwrap().frames[7].flags & NEST_SKIP_MASK,
            0,
            "a deeper invocation registers no skip"
        );
        for _ in 0..249 {
            thread.entry(50, 1);
        }
        assert_eq!(thread.trips, 1, "the flood trips the breaker");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(
            state.frames[(state.depth - 1) as usize],
            record(41, 40, STACK_BASE - 6 * FRAME),
            "the top-slot record is kept, with no skip"
        );
        thread.ret(41);
        assert!(
            thread.completed().is_empty(),
            "the overflow 41 credits nothing"
        );
        assert_eq!(thread.legacy_returns, 1);
        thread.ret(41);
        assert_eq!(thread.completed(), &[40], "credited at its own return");
    }

    /// A depth-overflow invocation at a
    /// tracked NON-top slot (no skip) is still live when an
    /// unrelated trip drains the row and keeps a record keyed on that
    /// slot. Its return fires before the genuine trigger's; identity
    /// sends it legacy, and the wrapper credits at its own trigger.
    #[test]
    fn non_top_overflow_trigger_return_never_consumes_the_record() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 2 + slot);
        }
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        thread.entry(21, 1);
        assert_eq!(
            thread.state.as_ref().unwrap().frames[7].flags & NEST_SKIP_MASK,
            0,
            "not the top slot"
        );
        // Feeds so far: 21 and the overflow 21; the 254th flood
        // entry is the 256th unpopped entry and trips.
        for _ in 0..254 {
            thread.entry(60, 1);
        }
        assert_eq!(thread.trips, 1);
        assert_eq!(
            live(thread.state.as_ref().unwrap()),
            &[record(21, 20, STACK_BASE)],
            "counted 30..35 drop to their own STARTs"
        );
        for _ in 0..254 {
            thread.ret(60);
        }
        assert_eq!(thread.legacy_returns, 254);
        thread.ret(21);
        assert_eq!(
            thread.completed(),
            &[] as &[u32],
            "the overflow 21 credits nothing"
        );
        assert_eq!(
            thread.legacy_returns, 255,
            "it runs legacy on its own START"
        );
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(
            thread.legacy_returns, 261,
            "dropped counted frames run legacy"
        );
        thread.ret(21);
        assert_eq!(thread.completed(), &[20]);
        assert!(thread.state.is_none());
    }

    /// Ember fix9 B1 / DS fix9 1 / Devin fix9 F1 shape B, reached
    /// through real traffic: a first drain retains records 21 and
    /// 31; then a recursive duplicate of 31 (under counted 40) and
    /// of 21 (under counted 50) are live at a second trip. The
    /// fix9 drain dropped record 31 and exposed record 21 to the
    /// 21 duplicate's return. Identity: both duplicates leave on
    /// their silencers, both wrappers credit at their own triggers.
    #[test]
    fn compound_duplicates_after_two_trips_credit_only_their_own_returns() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.entry_tail(30, 2, true);
        thread.entry(31, 2);
        for slot in 33..37u32 {
            thread.entry(slot, 1);
        }
        for _ in 0..250 {
            thread.entry(60, 1);
        }
        assert_eq!(thread.trips, 1);
        for slot in (33..37u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(
            live(thread.state.as_ref().unwrap()),
            &[
                record(21, 20, STACK_BASE),
                record(31, 30, STACK_BASE - FRAME)
            ]
        );
        thread.entry(40, 2);
        thread.entry(31, 2);
        thread.entry(50, 1);
        thread.entry(21, 1);
        thread.entry(52, 1);
        thread.entry(53, 1);
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        // Feeds so far: 31, 21, 52, 53; the 252nd flood entry is the
        // 256th unpopped entry and trips.
        for _ in 0..252 {
            thread.entry(61, 1);
        }
        assert_eq!(thread.trips, 2);
        for _ in 0..252 {
            thread.ret(61);
        }
        assert_eq!(thread.legacy_returns, 252);
        for slot in [53, 52, 21, 50, 31, 40] {
            thread.ret(slot);
        }
        assert!(
            thread.completed().is_empty(),
            "no duplicate credits a wrapper"
        );
        assert_eq!(thread.legacy_returns, 254, "only the counted 50 and 40");
        thread.ret(31);
        thread.ret(21);
        assert_eq!(thread.completed(), &[30, 20]);
        assert!(thread.state.is_none());
    }

    /// A suppressed recursive inner live at a trip must never reach
    /// the legacy path: there it would consume the counted outer's
    /// same-slot START and report the outer call with the inner's
    /// return. The inner keeps a silencer; the outer's own return
    /// runs legacy on its own START.
    #[test]
    fn drained_recursive_inner_never_reaches_the_outer_start() {
        let mut thread = Thread::new();
        thread.entry(21, 1);
        thread.entry(21, 1);
        for slot in 30..36u32 {
            thread.entry(slot, 1);
        }
        for _ in 0..249 {
            thread.entry(60, 1);
        }
        assert_eq!(thread.trips, 1);
        for _ in 0..249 {
            thread.ret(60);
        }
        for slot in (30..36u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.legacy_returns, 249);
        thread.ret(21);
        assert_eq!(thread.legacy_returns, 249, "the inner leaves silently");
        assert!(thread.state.is_none());
        thread.ret(21);
        assert_eq!(thread.legacy_returns, 250, "only the outer runs legacy");
    }

    /// Fold at the depth cap: a counted tail wrapper as the eighth
    /// frame, its jump target (same object, same frame) folds into
    /// it instead of going untracked; the target's return observes
    /// the frame and completes the wrapper exactly once. Without the
    /// fold the target lands legacy at its own slot and the wrapper's
    /// `START` orphans.
    #[test]
    fn jump_target_at_the_depth_cap_folds_into_its_wrapper() {
        let mut thread = Thread::new();
        for slot in 30..37u32 {
            thread.entry(slot, slot);
        }
        thread.entry_tail(20, 1, true);
        assert_eq!(thread.state.as_ref().unwrap().depth, 8);
        thread.entry(21, 1);
        assert_eq!(thread.suppressed, 1, "the target folds as internal");
        assert_eq!(thread.untracked, 0);
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 8, "no push");
        assert_eq!(state.frames[7].flags & NEST_FOLDED, NEST_FOLDED);
        assert_eq!(state.tally(), 1, "the target's return discharges it");
        // A deeper same-object call under the folded target is a
        // depth-overflow entry (another frame): untracked.
        thread.entry(22, 1);
        assert_eq!(thread.untracked, 1);
        thread.ret(22);
        assert_eq!(
            thread.legacy_returns, 1,
            "the deeper call is not the target"
        );
        assert!(thread.completed().is_empty());
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "credited at the target's return");
        assert_eq!(thread.state.as_ref().unwrap().tally(), 0);
        for slot in (30..37u32).rev() {
            thread.ret(slot);
        }
        assert_eq!(thread.completed(), &[20, 36, 35, 34, 33, 32, 31, 30]);
        assert!(thread.state.is_none());
        assert_eq!(thread.start_gaps, 0);
    }

    /// A suppressed tail link at the cap folds too (no tally: it
    /// never returns), and the chain's final target folds into the
    /// same frame; its return cascades through the link to the
    /// counted wrapper below.
    #[test]
    fn tail_link_and_target_fold_and_cascade_to_the_wrapper() {
        let mut thread = Thread::new();
        for slot in 30..37u32 {
            thread.entry(slot, slot);
        }
        thread.entry_tail(20, 1, true);
        thread.entry_tail(21, 1, true);
        thread.entry(22, 1);
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.depth, 8);
        assert_eq!(state.tally(), 1, "only the returning target feeds it");
        thread.ret(22);
        assert_eq!(thread.completed(), &[20]);
        assert_eq!(thread.state.as_ref().unwrap().tally(), 0);
    }

    /// A tail-marked slot whose jump target belongs to another object
    /// (the wrong-object residual) does not fold: the target goes
    /// untracked at the cap with its own `START`, and its return —
    /// observing the tail's frame — lands legacy on that `START`
    /// rather than crediting the wrapper (`NEST_FOLDED` gates the
    /// tail path).
    #[test]
    fn foreign_object_target_at_the_cap_never_takes_the_tail_path() {
        let mut thread = Thread::new();
        for slot in 30..37u32 {
            thread.entry(slot, slot);
        }
        thread.entry_tail(20, 1, true);
        thread.entry(21, 2);
        assert_eq!(thread.untracked, 1, "no fold across objects");
        assert_eq!(
            thread.state.as_ref().unwrap().frames[7].flags & NEST_FOLDED,
            0
        );
        thread.ret(21);
        assert!(thread.completed().is_empty(), "no credit for the wrapper");
        assert_eq!(
            thread.legacy_returns, 1,
            "the target pairs with its own START"
        );
    }

    /// A tail-marked entry the tracker cannot hold never returns, so
    /// it opens no `START` (a counted gap, never an orphan a later
    /// same-slot credit could consume) and feeds neither the tally
    /// nor a skip. Its target is then an ordinary untracked entry.
    #[test]
    fn untracked_tail_entries_open_no_start() {
        assert!(nest_entry_keeps_start(
            NestEntryVerdict::Count,
            cell(1, true)
        ));
        assert!(nest_entry_keeps_start(
            NestEntryVerdict::Untracked,
            cell(1, false)
        ));
        assert!(nest_entry_keeps_start(
            NestEntryVerdict::Tripped,
            cell(1, false)
        ));
        assert!(!nest_entry_keeps_start(
            NestEntryVerdict::Untracked,
            cell(1, true)
        ));
        assert!(!nest_entry_keeps_start(
            NestEntryVerdict::Tripped,
            cell(1, true)
        ));
        assert!(!nest_entry_keeps_start(
            NestEntryVerdict::Suppress,
            cell(1, false)
        ));

        let mut thread = Thread::new();
        for slot in 30..38u32 {
            thread.entry(slot, slot);
        }
        let tally = thread.state.as_ref().unwrap().tally();
        thread.entry_tail(37, 37, true);
        assert_eq!(thread.untracked, 1);
        assert_eq!(thread.start_gaps, 1, "no START for the untracked tail");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(state.tally(), tally, "a tail never returns: no tally");
        assert_eq!(
            state.frames[7].flags & NEST_SKIP_MASK,
            0,
            "nor a skip at the top"
        );
        thread.entry(21, 37);
        assert_eq!(thread.untracked, 2);
        thread.ret(21);
        assert_eq!(thread.legacy_returns, 1);
        thread.ret(37);
        assert_eq!(thread.completed(), &[37], "the top frame is not skipped");

        // At the cap a tail entry neither feeds nor trips the
        // breaker; below the cap a nested tail entry that is not a
        // jump target trips like any suppressed entry, drains, and
        // opens no START.
        let mut thread = Thread::new();
        thread.entry(20, 1);
        for _ in 0..255 {
            thread.entry(30, 1);
        }
        thread.entry_tail(40, 1, true);
        assert_eq!(thread.trips, 0, "a tail at the cap never trips");
        assert_eq!(thread.start_gaps, 1);
        let mut thread = Thread::new();
        thread.entry(20, 1);
        thread.state.as_mut().unwrap().unsettled = NEST_UNSETTLED_TRIP - 1;
        thread.entry_tail(40, 1, true);
        assert_eq!(thread.trips, 1);
        assert_eq!(thread.start_gaps, 1);
    }

    /// The jump target of the top tail frame never trips the
    /// breaker: tripping there would drop the pending wrapper while
    /// its target's return is still coming. It pushes; the next
    /// entry trips, and the drain keeps the wrapper's record.
    #[test]
    fn jump_target_never_trips_the_breaker() {
        let mut thread = Thread::new();
        thread.entry(10, 1);
        thread.entry_tail(20, 2, true);
        thread.state.as_mut().unwrap().unsettled = NEST_UNSETTLED_TRIP - 1;
        thread.entry(21, 2);
        assert_eq!(thread.trips, 0, "the target is exempt");
        assert_eq!(thread.suppressed, 1);
        thread.entry(22, 2);
        assert_eq!(thread.trips, 1, "the next entry trips");
        let state = thread.state.as_ref().unwrap();
        assert_eq!(live(state), &[record(21, 20, STACK_BASE - FRAME)]);
        thread.ret(22);
        thread.ret(21);
        assert_eq!(thread.completed(), &[20]);
    }

    /// A drain with a folded tail frame on top keeps an exact entry
    /// keyed on the folded target's `(slot, ret_sp)`: a record
    /// crediting the pending counted wrapper, or a silencer when the
    /// chain has no counted wrapper (a suppressed tail wrapper). Only
    /// the folded target's own return consumes it: another frame, or
    /// another slot at the same frame, lands legacy.
    #[test]
    fn drain_keeps_folded_tail_frames_keyed_on_the_target() {
        let mut thread = Thread::new();
        for slot in 30..37u32 {
            thread.entry(slot, slot);
        }
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        let mut state = thread.state.take().unwrap();
        let folded_sp = state.frames[7].ret_sp;
        state.drain();
        assert_eq!(live(&state), &[record(21, 20, folded_sp)]);
        assert_eq!(
            state.on_return(21, folded_sp - FRAME),
            NestReturnVerdict::Legacy
        );
        assert_eq!(state.depth, 1, "another frame never consumes it");
        assert_eq!(state.on_return(22, folded_sp), NestReturnVerdict::Legacy);
        assert_eq!(
            state.depth, 1,
            "another slot at the frame never consumes it"
        );
        assert_eq!(
            state.on_return(21, folded_sp),
            NestReturnVerdict::Complete(20)
        );
        assert!(state.is_empty());

        let mut thread = Thread::new();
        for slot in 30..36u32 {
            thread.entry(slot, slot);
        }
        thread.entry(10, 1);
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        assert_eq!(thread.suppressed, 2, "suppressed wrapper and folded target");
        let mut state = thread.state.take().unwrap();
        let folded_sp = state.frames[7].ret_sp;
        state.drain();
        assert_eq!(live(&state), &[silencer(21, folded_sp)]);
        assert_eq!(state.on_return(21, folded_sp), NestReturnVerdict::Silent);
        assert!(state.is_empty());
    }

    /// The identity helpers: an entry's identity is the stack
    /// pointer its own return probe sees (one return address above
    /// the entry's, per ABI word), and "deeper" is the strict
    /// wrapping compare over the truncated values (exact within the
    /// documented 2 GiB span, including across the 32-bit wrap).
    #[test]
    fn identity_helpers_match_the_return_probe() {
        assert_eq!(nest_ret_sp(0x7fff_ffff_e000, 8), 0xffff_e008);
        assert_eq!(nest_ret_sp(0xffd0_0000, 4), 0xffd0_0004);
        assert_eq!(nest_ret_sp(0x1_ffff_fffc, 8), 0x4, "truncation wraps");
        assert!(nest_sp_deeper(0x1000, 0x1040), "a lower frame is deeper");
        assert!(!nest_sp_deeper(0x1040, 0x1000));
        assert!(
            !nest_sp_deeper(0x1000, 0x1000),
            "the same frame is not deeper"
        );
        assert!(nest_sp_deeper(0xffff_fff0, 0x10), "across the wrap");
        assert!(!nest_sp_deeper(0x10, 0xffff_fff0));
    }

    /// BPF wiring of the tracker, pinned on the real BPF source with
    /// a negative control per site (the BPF crate has no host tests):
    /// the entry root passes the invocation identity and the narrowed
    /// effective descriptor and keeps no START for a `TailGap`
    /// (checked before the aggregate start and the START); the
    /// return root passes the observed return stack pointer;
    /// `nest_entry` drains on a trip (handing the drain the tripping
    /// entry's identity) and files exactly one untracked evidence per
    /// untracked entry; the narrowing helper keeps all three
    /// narrowing conditions (dropping any one reddens); the relay
    /// token body stamps every field with the `completed == 2`
    /// discriminant exactly once. Both counter-bank entry roots
    /// count a `TailGap` entry in the bank and open no START
    /// (`open_start` zero), and pass the identity.
    #[test]
    fn bpf_nest_wiring_is_pinned() {
        fn squash(text: &str) -> std::string::String {
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        fn read(rel: &str) -> std::string::String {
            let path = std::format!("{}/../ebpf/src/{rel}", env!("CARGO_MANIFEST_DIR"));
            squash(&std::fs::read_to_string(&path).expect("BPF source"))
        }
        let pins: &[&str] = &[
            // Narrowing, at the helper and its call.
            "fn nesting_entry_descriptor(descriptor: u32, count_only: bool, flags: u64) -> u32 { \
             length_entry_descriptor( descriptor, count_only || flags & FLAG_POLICY_AGGREGATE != 0 \
             || cfg!(feature = \"counter-broad\"), ) }",
            "let entry_descriptor = nesting_entry_descriptor(cookie_descriptor(cookie), count_only, flags);",
            "entry_ret_sp(&ctx, layout), entry_descriptor, ) {",
            // A suppressed entry relays at most its length evidence
            // (journal roots, relay sources only) and still leaves
            // before STATS/START: never a count.
            "NestEntryAction::Suppress => { \
             #[cfg(p11scope_journal_roots)] if JOURNAL \
             && p11scope_ebpf_common::evidence_table::length_relay_source(entry_descriptor) \
             { relay_token(completed, key.pid_tgid, object_cell, entry_descriptor, layout); } \
             return 0; }",
            "let target = unsafe { &*row }.fold_target(object_cell); if target >= MAX_SLOTS { return; }",
            // The token body: the outer key, the inner descriptor and
            // layout, zeroed flags, and the `completed == 2`
            // discriminant that keeps the token out of the ordinary
            // completion path.
            "unsafe { \
             core::ptr::addr_of_mut!((*completed).key.pid_tgid).write(pid_tgid); \
             core::ptr::addr_of_mut!((*completed).key.slot).write(target); \
             core::ptr::addr_of_mut!((*completed).key._pad).write(0); \
             core::ptr::addr_of_mut!((*completed).descriptor).write(descriptor); \
             core::ptr::addr_of_mut!((*completed).layout).write(match layout { \
             LinuxLayout::Lp64 => 1, LinuxLayout::Ilp32 => 2, }); \
             core::ptr::addr_of_mut!((*completed).switched).write(0); \
             core::ptr::addr_of_mut!((*completed).reserved).write(0); \
             core::ptr::addr_of_mut!((*completed).completed).write(2); }",
            // Identity at entry and return.
            "entry_ret_sp(&ctx, layout),",
            "let word = if matches!(layout, LinuxLayout::Ilp32) { 4 } else { 8 };",
            "nest_ret_sp(unsafe { (*ctx.regs).rsp }, word)",
            "nest_return(helpers::bpf_get_current_pid_tgid(), slot, return_sp(&ctx))",
            "unsafe { (*ctx.regs).rsp as u32 }",
            // The outlined return keeps the identity it was handed.
            "nest_on_return(&mut verdict, state, slot, ret_sp);",
            // TailGap: counted, then no START.
            "NestEntryAction::TailGap => tail_gap = true,",
            "counter_add(unsafe { core::ptr::addr_of_mut!((*stats).entered) }, 1); } if tail_gap {",
            // Trip drains; one evidence per untracked entry.
            "if verdict == NestEntryVerdict::Tripped { state.drain_tripped(slot, ret_sp); }",
            "NestEntryVerdict::Untracked | NestEntryVerdict::Tripped => { \
             bump_evidence(EVIDENCE_NEST_UNTRACKED); if nest_entry_keeps_start(verdict, object_cell) \
             { NestEntryAction::Untracked } else { NestEntryAction::TailGap } }",
        ];
        let main = read("main.rs");
        for pin in pins {
            assert!(main.contains(&squash(pin)), "BPF main.rs lost: {pin}");
        }
        // The nesting word (4 for ILP32, 8 for LP64) lives in both
        // per-arch `entry_ret_sp` arms: exactly two copies.
        assert_eq!(
            main.matches(&squash(
                "let word = if matches!(layout, LinuxLayout::Ilp32) { 4 } else { 8 };"
            ))
            .count(),
            2,
            "both entry_ret_sp arms carry the word"
        );
        // Ordering: the TailGap return precedes the aggregate start
        // and every START constructor in the entry root.
        let gap = main.find("if tail_gap {").unwrap();
        assert!(gap < main.find("record_aggregate_start(&key);").unwrap());
        assert!(gap < main.find("p11_owner_start_begin(&key, &seed)").unwrap());
        assert_eq!(main.matches("if tail_gap {").count(), 1);
        // The relay token precedes STATS: the suppressed return
        // leaves before any count.
        let relay = main.find("relay_token(completed, key.pid_tgid").unwrap();
        assert!(relay < main.find("(*stats).entered").unwrap());
        assert_eq!(main.matches("relay_token(completed,").count(), 1);
        // The token discriminant is stamped exactly once: no second
        // `completed == 2` write can fork the token path.
        assert_eq!(main.matches("(*completed).completed).write(2);").count(), 1);
        let bank = read("counter_bank_proof.rs");
        let bank_pins: &[(&str, usize)] = &[
            ("entry_ret_sp(&ctx, layout),", 2),
            (
                "nest_return(helpers::bpf_get_current_pid_tgid(), slot, return_sp(&ctx))",
                2,
            ),
            ("let mut open_start = 1;", 2),
            ("NestEntryAction::TailGap => open_start = 0,", 2),
            (
                "NestEntryAction::Suppress => { stop_gate_leave(); return 0; }",
                2,
            ),
            (
                "unsafe { p11_bank_enter(slot, helpers::bpf_get_current_pid_tgid(), open_start) };",
                1,
            ),
            (
                "unsafe { p11_bank_enter_timed(slot, pid_tgid, ts, open_start) };",
                1,
            ),
        ];
        let bank_holds = |text: &str| {
            bank_pins
                .iter()
                .all(|(pin, count)| text.matches(&squash(pin)).count() == *count)
        };
        assert!(
            bank_holds(&bank),
            "counter_bank_proof.rs lost a nesting pin"
        );
        // Negative controls per bank site: a TailGap that opens a START,
        // a bridge that ignores the gap, a lost identity.
        for (from, to) in [
            ("TailGap => open_start = 0,", "TailGap => open_start = 1,"),
            ("pid_tgid(), open_start) };", "pid_tgid(), 1) };"),
            ("ts, open_start) };", "ts, 1) };"),
            ("entry_ret_sp(&ctx, layout),", "0,"),
            ("let mut open_start = 1;", "let mut open_start = 0;"),
        ] {
            for nth in 0..bank.matches(from).count() {
                let at = bank.match_indices(from).nth(nth).unwrap().0;
                let mutated = std::format!("{}{}{}", &bank[..at], to, &bank[at + from.len()..]);
                assert!(
                    !bank_holds(&mutated),
                    "bank mutant {from} -> {to} #{nth} must redden"
                );
            }
        }
        // Native bridges: a zero `open_start` returns after counting
        // `entered`, before the owner START constructor.
        for native in ["counter_bank_proof.c", "counter_bank_timing.c"] {
            let path = std::format!("{}/../ebpf/native/{native}", env!("CARGO_MANIFEST_DIR"));
            let text = squash(&std::fs::read_to_string(&path).expect("native source"));
            let counted = text.find("->entered);").unwrap();
            let gate = text.find("if (!open_start) return 0;").unwrap();
            let start = text.find("p11_owner_start_aggregate(&key,").unwrap();
            assert!(
                counted < gate && gate < start,
                "{native}: count, then gate, then START"
            );
            assert_eq!(
                text.matches("if (!open_start) return 0;").count(),
                1,
                "{native}"
            );
        }
        // Negative controls: each narrowing disjunct, the identity
        // word, the drain and the single bump.
        for (from, to) in [
            ("count_only || flags", "flags"),
            ("!= 0 || cfg!", "!= 0 && cfg!"),
            ("{ 4 } else { 8 }", "{ 8 } else { 8 }"),
            (
                "{ state.drain_tripped(slot, ret_sp); }",
                "{ state.drain_tripped(slot, 0); }",
            ),
            (
                "{ state.drain_tripped(slot, ret_sp); }",
                "{ state.drain(); }",
            ),
            ("bump_evidence(EVIDENCE_NEST_UNTRACKED); if", "if"),
            ("slot, return_sp(&ctx))", "slot, 0)"),
            ("state, slot, ret_sp);", "state, slot, 0);"),
        ] {
            // Replace every occurrence: per-arch twins share text,
            // and a mutant must redden all of its copies at once.
            let mutated = main.replace(from, to);
            assert_ne!(mutated, main, "the control {from} applies");
            assert!(
                pins.iter().any(|pin| !mutated.contains(&squash(pin))),
                "mutant {from} -> {to} must redden"
            );
        }
    }

    /// Randomized model check of the whole tracker (entries, pops,
    /// cascades, skips, forced trips and drains, dead-entry
    /// discards) against an independent oracle that knows which
    /// invocation each return belongs to. The model keeps START per
    /// slot exactly like the BPF map (a counted entry inserts its
    /// slot's row with NOEXIST, a collision removing both; a
    /// `Complete(c)` or `Legacy` return consumes row `c` or the
    /// returning slot). Oracle: a consumed START always
    /// belongs to an invocation whose frame this return ends (the
    /// returning invocation itself or its tail-chain wrapper), a
    /// `Silent` return is always a suppressed invocation, and at
    /// the end of every sequence each START still held belongs to a
    /// live or abandoned invocation (no orphan of a returned one).
    /// Tail wrappers jump to a probed same-object target in their
    /// own frame at any depth, including past the depth cap and at
    /// forced trips; untracked tail entries open no `START`
    /// (`nest_entry_keeps_start`). Abandonment (a longjmp to an
    /// ancestor: the invocations above it end with no return probe)
    /// is generated, and later calls at the same depth reuse the
    /// abandoned frames' stack pointers (sibling frames are drawn
    /// from sixteen offsets), so stale entries meet same-frame,
    /// same-slot invocations in every row shape.
    #[test]
    fn randomized_tracker_never_misattributes_a_return() {
        struct Call {
            id: usize,
            slot: u32,
            frame: u32,
            ret_sp: u32,
            tail_open: bool,
            suppressed: bool,
        }
        const OBJECT: [u32; 8] = [1, 1, 1, 2, 2, 0, 1, 2];
        const TAIL: [bool; 8] = [false, false, false, false, false, false, true, true];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        let mut checked_returns = 0u64;
        let mut drains = 0u64;
        let mut record_credits = 0u64;
        let mut folds = 0u64;
        let mut skips = 0u64;
        let mut abandons = 0u64;
        let mut reused = 0u64;
        let mut stale_starts = 0u64;
        let mut start_gaps = 0u64;
        for _sequence in 0..4000 {
            let mut state: Option<NestState> = None;
            let mut calls: Vec<Call> = Vec::new();
            let mut start: [Option<(u32, usize)>; 8] = [None; 8];
            let mut frames = 0u32;
            let mut ids = 0usize;
            let mut owner: Vec<u32> = Vec::new();
            let mut abandoned: Vec<bool> = Vec::new();
            let mut dead_sps: Vec<u32> = Vec::new();
            let mut trace: Vec<std::string::String> = Vec::new();
            for _step in 0..160 {
                let must_enter = calls.last().is_some_and(|call| call.tail_open);
                if !must_enter && !calls.is_empty() && next(100) < 4 {
                    // longjmp to an ancestor: every invocation above
                    // the cut ends without a return probe, and so
                    // does every one sharing a cut invocation's
                    // frame (a tail chain has one frame).
                    let cut = next(calls.len() as u64) as usize;
                    let mut cut_frames: Vec<u32> = Vec::new();
                    while calls.len() > cut
                        || calls
                            .last()
                            .is_some_and(|below| cut_frames.contains(&below.frame))
                    {
                        let call = calls.pop().unwrap();
                        abandoned[call.id] = true;
                        dead_sps.push(call.ret_sp);
                        cut_frames.push(call.frame);
                    }
                    abandons += 1;
                    trace.push(std::format!("abandon to depth {}", calls.len()));
                    continue;
                }
                let enter_now =
                    must_enter || calls.is_empty() || (calls.len() < 14 && next(100) < 55);
                if enter_now {
                    let slot = if must_enter {
                        let jumper = calls.last().unwrap().slot as usize;
                        let object = OBJECT[jumper];
                        loop {
                            let candidate = next(8) as usize;
                            if OBJECT[candidate] == object && !TAIL[candidate] {
                                break candidate as u32;
                            }
                        }
                    } else {
                        next(8) as u32
                    };
                    let (frame, ret_sp) = match calls.last_mut() {
                        Some(top) if top.tail_open => {
                            top.tail_open = false;
                            (top.frame, top.ret_sp)
                        }
                        Some(top) => {
                            frames += 1;
                            (frames, top.ret_sp - 16 * (1 + next(16) as u32))
                        }
                        None => {
                            frames += 1;
                            (frames, STACK_BASE)
                        }
                    };
                    let id = ids;
                    ids += 1;
                    owner.push(frame);
                    abandoned.push(false);
                    if dead_sps.contains(&ret_sp) {
                        reused += 1;
                    }
                    let object = OBJECT[slot as usize];
                    let is_tail = TAIL[slot as usize];
                    let mut suppressed = false;
                    let mut keeps_start = true;
                    if object != SLOT_OBJECT_UNKNOWN {
                        let row = state.get_or_insert_default();
                        if next(100) < 3 {
                            row.unsettled = (row.unsettled & !0xFFFF) | (NEST_UNSETTLED_TRIP - 1);
                        }
                        let before = row.depth;
                        let verdict = row.on_entry(slot, cell(object, is_tail), 0, ret_sp);
                        keeps_start = nest_entry_keeps_start(verdict, cell(object, is_tail));
                        if verdict == NestEntryVerdict::Suppress && row.depth == before {
                            folds += 1;
                        }
                        if verdict != NestEntryVerdict::Suppress && !keeps_start {
                            start_gaps += 1;
                        }
                        match verdict {
                            NestEntryVerdict::Suppress => suppressed = true,
                            NestEntryVerdict::Tripped => {
                                row.drain_tripped(slot, ret_sp);
                                drains += 1;
                            }
                            NestEntryVerdict::Count | NestEntryVerdict::Untracked => {}
                        }
                    }
                    if keeps_start {
                        // START inserts with NOEXIST: a same-slot
                        // collision removes the live START and refuses
                        // the new one (task_owner.c), so neither
                        // invocation keeps numeric authority.
                        let slot_start = &mut start[slot as usize];
                        if slot_start.take().is_none() {
                            *slot_start = Some((frame, id));
                        }
                    }
                    trace.push(std::format!(
                        "enter#{id} slot {slot} frame {frame} sp {ret_sp:#x} tail {is_tail} supp {suppressed} row {:?}",
                        state.as_ref().map(|row| (row.depth, row.frames))
                    ));
                    calls.push(Call {
                        id,
                        slot,
                        frame,
                        ret_sp,
                        tail_open: is_tail,
                        suppressed,
                    });
                } else {
                    let call = calls.pop().unwrap();
                    // The slots this frame's return may credit: its own
                    // and its tail chain's (they share the frame).
                    let mut chain_slots: Vec<u32> = std::vec![call.slot];
                    while calls.last().is_some_and(|below| below.frame == call.frame) {
                        chain_slots.push(calls.pop().unwrap().slot);
                    }
                    if state.as_ref().is_some_and(|row| {
                        row.depth > 0 && {
                            let top = row.frames[(row.depth - 1) as usize];
                            top.flags & NEST_SKIP_MASK != 0
                                && top.ret_sp == call.ret_sp
                                && nest_match_slot(top.flags, top.slot) == call.slot
                        }
                    }) {
                        skips += 1;
                    }
                    let was_record = state.as_ref().is_some_and(|row| {
                        row.depth > 0
                            && row.frames[(row.depth - 1) as usize].flags
                                & (NEST_DRAINED | NEST_SILENT)
                                == NEST_DRAINED
                    });
                    let verdict = match state.as_mut() {
                        Some(row) => {
                            // The BPF roots run the outlined wrapper:
                            // it must write exactly the method's
                            // verdict and leave exactly its row.
                            let mut direct = *row;
                            let expected = direct.on_return(call.slot, call.ret_sp);
                            let mut verdict = NestReturnVerdict::Legacy;
                            nest_on_return(&mut verdict, row, call.slot, call.ret_sp);
                            assert_eq!(verdict, expected, "outlined return verdict");
                            assert_eq!(*row, direct, "outlined return row");
                            if row.is_empty() {
                                state = None;
                            }
                            verdict
                        }
                        None => NestReturnVerdict::Legacy,
                    };
                    let consumed = match verdict {
                        NestReturnVerdict::Silent => {
                            assert!(
                                call.suppressed,
                                "Silent for a counted invocation\n{}",
                                trace.join("\n")
                            );
                            None
                        }
                        NestReturnVerdict::Complete(credit) => {
                            if was_record {
                                record_credits += 1;
                            }
                            start[credit as usize].take()
                        }
                        NestReturnVerdict::Legacy => start[call.slot as usize].take(),
                    };
                    trace.push(std::format!(
                        "ret slot {} frame {} sp {:#x} -> {verdict:?} row {:?}",
                        call.slot,
                        call.frame,
                        call.ret_sp,
                        state.as_ref().map(|row| (row.depth, row.frames))
                    ));
                    // The one START the tracker cannot keep apart is an
                    // abandoned invocation's: `START` is keyed per slot,
                    // so the next return that runs at that slot (legacy,
                    // its own counted pop, or its chain's wrapper credit)
                    // finds the stale row exactly as untracked p11scope
                    // would. A credit to a slot outside this frame's
                    // chain never may.
                    let in_chain = match verdict {
                        NestReturnVerdict::Complete(credit) => chain_slots.contains(&credit),
                        NestReturnVerdict::Legacy => true,
                        NestReturnVerdict::Silent => false,
                    };
                    if let Some((frame, id)) = consumed
                        .filter(|&(frame, id)| !(frame != call.frame && in_chain && abandoned[id]))
                    {
                        assert_eq!(
                            frame,
                            call.frame,
                            "START of invocation {id} (frame {}) consumed by a return of frame {} ({verdict:?})\n{}",
                            owner[id],
                            call.frame,
                            trace.join("\n")
                        );
                    }
                    if let Some((_, id)) = consumed.filter(|&(frame, _)| frame != call.frame) {
                        assert!(abandoned[id]);
                        stale_starts += 1;
                    }
                    checked_returns += 1;
                }
            }
            // No orphan: every START still held belongs to a live
            // invocation or to one that ended without its return.
            for (slot, held) in start.iter().enumerate() {
                if let Some((frame, id)) = *held {
                    assert!(
                        abandoned[id] || calls.iter().any(|call| call.id == id),
                        "orphan START at slot {slot} of returned invocation {id} (frame {frame})\n{}",
                        trace.join("\n")
                    );
                }
            }
        }
        assert!(checked_returns > 200_000, "{checked_returns}");
        assert!(drains > 1_000, "{drains}");
        assert!(record_credits > 50, "{record_credits}");
        assert!(folds > 1_000, "{folds}");
        assert!(skips > 20, "{skips}");
        assert!(abandons > 10_000, "{abandons}");
        assert!(reused > 1_000, "{reused}");
        std::println!(
            "returns {checked_returns} drains {drains} records {record_credits} folds {folds} \
             skips {skips} abandons {abandons} reused {reused} stale {stale_starts} gaps {start_gaps}"
        );
        assert!(start_gaps > 1_000, "{start_gaps}");
    }

    /// Cascade twin of the recursive trigger: two stacked suppressed
    /// impl frames. The inner return is silent; only the outer impl
    /// return cascades to the counted tail wrapper, exactly once.
    /// The cascade needs no drain ambiguity handling in this shape:
    /// stack order itself separates the invocations.
    #[test]
    fn cascade_duplicate_impl_completes_wrapper_once_at_outer_return() {
        let mut thread = Thread::new();
        thread.entry_tail(20, 1, true);
        thread.entry(21, 1);
        thread.entry(21, 1);
        thread.ret(21);
        assert!(
            thread.completed().is_empty(),
            "the recursive inner return credits nothing"
        );
        thread.ret(21);
        assert_eq!(thread.completed(), &[20], "wrapper credited once");
        assert!(thread.state.is_none());
    }

    /// Cascade over a retained record: a suppressed pop above the
    /// record stops at it (the record is not a tail link), stays
    /// silent, and the record still credits its wrapper at the
    /// trigger return.
    #[test]
    fn cascade_stops_at_a_retained_record() {
        let mut state = row(&[record(21, 20, 1000), frame(22, 1, NEST_SUPPRESSED, 900)]);
        assert_eq!(state.on_return(22, 900), NestReturnVerdict::Silent);
        assert_eq!(state.depth, 1, "the record stays live");
        assert_eq!(state.on_return(21, 1000), NestReturnVerdict::Complete(20));
        assert!(state.is_empty());
    }

    /// Kind relay through a suppressed middle: a kindless middle
    /// under a kindless outer takes the inner kind at its pop, and
    /// hands it to the counted outer at its own pop, before the
    /// outer completes.
    #[test]
    fn inner_kind_relays_through_suppressed_middle_to_counted_outer() {
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut state = NestState::default();
        assert_eq!(enter(&mut state, 20, 1, false, 0), NestEntryVerdict::Count);
        assert_eq!(
            enter(&mut state, 21, 1, false, 0),
            NestEntryVerdict::Suppress
        );
        assert_eq!(
            enter(&mut state, 22, 1, false, vscalar),
            NestEntryVerdict::Suppress
        );
        assert_eq!(state.on_return(22, STACK_BASE), NestReturnVerdict::Silent);
        assert_eq!(
            state.frames[1].flags & NEST_KIND_MASK,
            (vscalar as u32) << NEST_KIND_SHIFT,
            "the inner pop relays its kind to the suppressed middle"
        );
        assert_eq!(
            state.frames[0].flags & NEST_KIND_MASK,
            0,
            "the outer is still kindless while the middle is live"
        );
        assert_eq!(state.on_return(21, STACK_BASE), NestReturnVerdict::Silent);
        assert_eq!(
            state.frames[0].flags & NEST_KIND_MASK,
            (vscalar as u32) << NEST_KIND_SHIFT,
            "the middle pop hands the kind to the counted outer"
        );
        assert_eq!(
            state.on_return(20, STACK_BASE),
            NestReturnVerdict::Complete(20)
        );
    }

    /// Kind relay through a suppressed tail link: the inner pop
    /// relays to the suppressed tail frame, and the cascade discard
    /// hands it on to the counted tail wrapper it completes.
    #[test]
    fn inner_kind_relays_through_suppressed_tail_to_counted_wrapper() {
        let vscalar = crate::evidence_table::LENGTH_KIND_VSCALAR;
        let mut state = NestState::default();
        assert_eq!(enter(&mut state, 20, 1, true, 0), NestEntryVerdict::Count);
        assert_eq!(
            enter(&mut state, 21, 1, true, 0),
            NestEntryVerdict::Suppress
        );
        assert_eq!(
            enter(&mut state, 22, 1, false, vscalar),
            NestEntryVerdict::Suppress
        );
        assert_eq!(
            state.on_return(22, STACK_BASE),
            NestReturnVerdict::Complete(20),
            "the cascade completes the wrapper"
        );
        assert_eq!(
            state.frames[0].flags & NEST_KIND_MASK,
            (vscalar as u32) << NEST_KIND_SHIFT,
            "the kind reaches the counted wrapper frame"
        );
    }
}
