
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
    let mut entries: Vec<NestFrame> = (0..7u32).map(|i| silencer(40 + i, 2000 - 64 * i)).collect();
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
