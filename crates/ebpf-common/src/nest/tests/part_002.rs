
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
