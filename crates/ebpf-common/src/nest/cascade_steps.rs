//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/nest.rs
//!
//! Unrolled drain, cascade and dead-frame steps.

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
