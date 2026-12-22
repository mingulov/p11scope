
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
    // The BPF source with each `include!`d part in place of its line.
    fn read(rel: &str) -> std::string::String {
        let path = std::format!("{}/../ebpf/src/{rel}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).expect("BPF source");
        let mut joined = std::string::String::new();
        for line in text.lines() {
            match line
                .strip_prefix("include!(\"")
                .and_then(|rest| rest.strip_suffix("\");"))
            {
                Some(part) => joined.push_str(&read(part)),
                None => joined.push_str(line),
            }
            joined.push('\n');
        }
        squash(&joined)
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
        let mutated = main.replacen(from, to, 1);
        assert_ne!(mutated, main, "the control {from} applies");
        assert!(
            pins.iter().any(|pin| !mutated.contains(&squash(pin))),
            "mutant {from} -> {to} must redden"
        );
    }
}
