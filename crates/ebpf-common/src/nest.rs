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
//! BPF keeps one [`NestState`] per thread (`pid_tgid` key) in the NEST
//! map, deleted when the thread drains and unconditionally at thread
//! exit and exec (`sched_process_exit`/`sched_process_exec`, before
//! any leader/scope check): a dead thread's row can never meet a
//! recycled TID, because the kernel runs the exit hook before the
//! TID is reusable and no probe of the exiting thread can fire after
//! it, and an exec with in-flight calls (same TID, new image, calls
//! never return) drops its stranded frames the same way. Returns pop
//! only their own
//! slot's top frame; anything else falls through to the legacy path,
//! so a missed entry behaves exactly as before this suppression
//! existed. A missed return (entry observed, return probe gone
//! before it fires) would stick its frame; attach never leaves an
//! entry without its return and replacement/retirement gate on
//! native ownership quiescence, so only out-of-band link death
//! could strand one.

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

/// One tracked in-flight frame: the probed slot, the dense object id
/// userspace recorded for it, and whether the entry suppressed it.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NestFrame {
    /// The probed slot (detailed/counter flavors) index.
    pub slot: u32,
    /// Dense object id from `SLOT_OBJECT`; never [`SLOT_OBJECT_UNKNOWN`].
    pub object: u32,
    /// `1` when the entry suppressed this frame as same-object
    /// internal, `0` when it counted it.
    pub suppressed: u32,
}

/// One thread's tracked nesting state (one NEST map value).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestState {
    /// Live frames in `frames[..depth]`; always `<= NEST_DEPTH`.
    pub depth: u32,
    pub _pad: u32,
    pub frames: [NestFrame; NEST_DEPTH],
}

impl Default for NestState {
    fn default() -> Self {
        Self {
            depth: 0,
            _pad: 0,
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
}

impl NestState {
    /// True when no frame is tracked (the BPF side deletes the row).
    pub fn is_empty(&self) -> bool {
        self.depth == 0
    }

    /// Decide one entry at `slot` in `object`. An unknown object
    /// never nests: it counts without pushing, so unknown slots
    /// cannot suppress each other and stay exactly legacy.
    pub fn on_entry(&mut self, slot: u32, object: u32) -> NestEntryVerdict {
        if object == SLOT_OBJECT_UNKNOWN {
            return NestEntryVerdict::Count;
        }
        if self.depth as usize >= NEST_DEPTH {
            return NestEntryVerdict::Untracked;
        }
        // Constant-trip scan: the loop guard (not the live depth)
        // bounds the verifier's exploration, and the inner guard
        // keeps the read inside the live prefix.
        let mut nested = false;
        let mut index = 0;
        while index < NEST_DEPTH {
            if index < self.depth as usize && self.frames[index].object == object {
                nested = true;
                break;
            }
            index += 1;
        }
        let position = self.depth as usize;
        self.frames[position] = NestFrame {
            slot,
            object,
            suppressed: u32::from(nested),
        };
        self.depth += 1;
        if nested {
            NestEntryVerdict::Suppress
        } else {
            NestEntryVerdict::Count
        }
    }

    /// Pop a return at `slot`. `Some(suppressed)` when the top frame
    /// is this call; `None` when no frame matches (missed entry,
    /// attach gap, untracked entry, or a return the entry never
    /// pushed for) so the caller runs the legacy path untouched.
    pub fn on_return(&mut self, slot: u32) -> Option<bool> {
        if self.depth == 0 || self.depth as usize > NEST_DEPTH {
            return None;
        }
        let top = self.depth as usize - 1;
        if self.frames[top].slot != slot {
            return None;
        }
        self.depth -= 1;
        Some(self.frames[top].suppressed != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One thread's NEST row exactly as the BPF entry/return wrappers
    /// drive it: counted/suppressed verdicts on entry, top-matched
    /// pops on return, row deleted at depth zero (and unconditionally
    /// at thread exit, which the kernel runs before the TID is
    /// reusable). `counted`/`suppressed`/`untracked` mirror the
    /// `STATS`/evidence outcomes per call.
    struct Thread {
        state: Option<NestState>,
        counted: u64,
        suppressed: u64,
        untracked: u64,
        legacy_returns: u64,
    }

    impl Thread {
        fn new() -> Self {
            Self {
                state: None,
                counted: 0,
                suppressed: 0,
                untracked: 0,
                legacy_returns: 0,
            }
        }

        fn entry(&mut self, slot: u32, object: u32) {
            if object == SLOT_OBJECT_UNKNOWN {
                self.counted += 1;
                return;
            }
            let state = self.state.get_or_insert_default();
            match state.on_entry(slot, object) {
                NestEntryVerdict::Count => self.counted += 1,
                NestEntryVerdict::Suppress => self.suppressed += 1,
                NestEntryVerdict::Untracked => {
                    self.counted += 1;
                    self.untracked += 1;
                }
            }
        }

        fn ret(&mut self, slot: u32) {
            let Some(state) = self.state.as_mut() else {
                self.legacy_returns += 1;
                return;
            };
            match state.on_return(slot) {
                Some(true) => {}
                Some(false) => {}
                None => self.legacy_returns += 1,
            }
            if state.is_empty() {
                self.state = None;
            }
        }

        /// The thread-exit hook: the row goes unconditionally, so a
        /// recycled TID starts outermost, never nested under a dead
        /// thread's calls.
        fn exit(&mut self) {
            self.state = None;
        }
    }

    /// NSS FIPS shape: one thread, one object, the `FC_*` wrapper slot
    /// calling the `C_*`/`NSC_*` implementation slot. Two probes, one
    /// application call: the outer counts, the inner suppresses.
    #[test]
    fn fc_wrapper_calling_nsc_counts_one_call() {
        let mut thread = Thread::new();
        let (softokn, fc_sign, c_sign) = (1, 10, 11);
        thread.entry(fc_sign, softokn);
        thread.entry(c_sign, softokn);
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

    /// Unknown-object slots never consult or pollute the thread
    /// state: every entry counts, every return is legacy.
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

    /// The frozen map inventory pins the NEST value at 104 bytes;
    /// the layout stays byte-stable or the freeze names the drift.
    #[test]
    fn nest_state_layout_pins_the_frozen_map_value() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<NestFrame>(), 12);
        assert_eq!(size_of::<NestState>(), 104);
        assert_eq!(align_of::<NestState>(), 4);
        assert_eq!(offset_of!(NestState, depth), 0);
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
        assert_eq!(state.on_entry(10, 1), NestEntryVerdict::Untracked);
        assert_eq!(state.on_return(10), None);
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
}
