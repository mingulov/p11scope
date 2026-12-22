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
