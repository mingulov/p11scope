//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/nest.rs
//!
//! The return side of a [`NestState`]: frame match, pop and tail cascade.

use super::*;

impl NestState {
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
}
