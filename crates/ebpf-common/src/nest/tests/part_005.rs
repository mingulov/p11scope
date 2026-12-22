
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
            let enter_now = must_enter || calls.is_empty() || (calls.len() < 14 && next(100) < 55);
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
                        && row.frames[(row.depth - 1) as usize].flags & (NEST_DRAINED | NEST_SILENT)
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
