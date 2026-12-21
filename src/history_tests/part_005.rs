
/// FU-1 via the real history drain (Package E): after the E20 same-domain
/// collision, the first owner mints a fresh PENDING GetID on the collided
/// key. Duplicates +1, exactly one record, joins/completions refused, and
/// neither the original nor the fresh mechanism publishes.
#[test]
fn e20_fu1_history_remint_on_live_tombstone_refuses_without_binding() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let pending_init = |pid: u32, cookie: u64, mechanism: u64| {
        let mut init = ev(pid, cookie, 0, 1);
        init.rv = pkcs11_types::CkRv::PENDING.0;
        init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
        init.mechanism = mechanism;
        init
    };
    let get_id = |pid: u32, cookie: u64| {
        let mut get = ev(pid, cookie, 0, 4);
        get.target_function = target;
        get.async_value = 42;
        get
    };
    let join = |pid: u32, cookie: u64| {
        let mut join = ev(pid, cookie, 0, 5);
        join.target_function = target;
        join.async_value = 42;
        join
    };
    let complete = |pid: u32, cookie: u64| {
        let mut complete = ev(pid, cookie, 0, 6);
        complete.target_function = target;
        complete
    };

    let (mut s, mut t, _) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    feed(
        &mut s,
        &mut t,
        [pending_init(100, 90, 0x101), pending_init(200, 20, 0x250)],
    );
    feed(&mut s, &mut t, [get_id(100, 90), get_id(200, 20)]);
    assert_eq!(s.semantic_evidence().async_duplicates, 1);
    assert_eq!(s.pending_at_end(), 1);

    // First owner mints a fresh PENDING operation and re-issues GetID.
    feed(&mut s, &mut t, [pending_init(100, 90, 0x103)]);
    assert_eq!(s.pending_at_end(), 2);
    feed(&mut s, &mut t, [get_id(100, 90)]);
    assert_eq!(
        s.semantic_evidence().async_duplicates,
        2,
        "re-mint on a live tombstone counts one more duplicate"
    );
    assert_eq!(s.pending_at_end(), 1, "the tombstone adds zero keys");

    feed(&mut s, &mut t, [join(100, 90)]);
    assert_eq!(s.semantic_evidence().async_orphans, 1);
    feed(&mut s, &mut t, [join(200, 20)]);
    assert_eq!(s.semantic_evidence().async_orphans, 2);
    feed(&mut s, &mut t, [complete(200, 20)]);
    assert_eq!(s.semantic_evidence().async_orphans, 3);
    feed(&mut s, &mut t, [complete(100, 90)]);
    assert_eq!(s.semantic_evidence().async_orphans, 4);
    assert!(s.mechanisms().get(&0x101).is_none());
    assert!(s.mechanisms().get(&0x103).is_none());
    assert!(s.mechanisms().get(&0x250).is_none());
    assert_eq!(s.pending_at_end(), 1);
}

/// FU-2 via the real history drain (Package E): `C_CloseSession` (slot 8)
/// and `C_CloseAllSessions` (slot 9) by each owner on a collided key leave
/// the tombstone live: one record, joins/completions still refused.
#[test]
fn e20_fu2_history_close_on_live_tombstone_preserves_refusal() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let pending_init = |pid: u32, cookie: u64, mechanism: u64| {
        let mut init = ev(pid, cookie, 0, 1);
        init.rv = pkcs11_types::CkRv::PENDING.0;
        init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
        init.mechanism = mechanism;
        init
    };
    let get_id = |pid: u32, cookie: u64| {
        let mut get = ev(pid, cookie, 0, 4);
        get.target_function = target;
        get.async_value = 42;
        get
    };

    // --- C_CloseSession by each owner. ---
    let (mut s, mut t, _) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    feed(
        &mut s,
        &mut t,
        [pending_init(100, 90, 0x101), pending_init(200, 20, 0x250)],
    );
    feed(&mut s, &mut t, [get_id(100, 90), get_id(200, 20)]);
    assert_eq!(s.semantic_evidence().async_duplicates, 1);
    feed(&mut s, &mut t, [ev(200, 20, 0, 8)]);
    assert_eq!(s.pending_at_end(), 1);
    feed(&mut s, &mut t, [ev(100, 90, 0, 8)]);
    assert_eq!(s.pending_at_end(), 1, "close detaches but never drops");
    assert_eq!(vector(&s), (2, 0, 2, 0, 2, 1));
    // Re-open both, joins/completions still refuse.
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    let mut join = ev(100, 90, 0, 5);
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    assert_eq!(s.semantic_evidence().async_orphans, 1);
    let mut complete = ev(200, 20, 0, 6);
    complete.target_function = target;
    feed(&mut s, &mut t, [complete]);
    assert_eq!(s.semantic_evidence().async_orphans, 2);
    assert_eq!(s.pending_at_end(), 1);

    // --- C_CloseAllSessions by each owner (fresh collision). ---
    let (mut s, mut t, _) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    feed(
        &mut s,
        &mut t,
        [pending_init(100, 90, 0x101), pending_init(200, 20, 0x250)],
    );
    feed(&mut s, &mut t, [get_id(100, 90), get_id(200, 20)]);
    let mut close_all_b = ev(200, 20, 0, 9);
    close_all_b.session = p11scope_ebpf_common::SESSION_NONE;
    feed(&mut s, &mut t, [close_all_b]);
    assert_eq!(s.pending_at_end(), 1);
    let mut close_all_a = ev(100, 90, 0, 9);
    close_all_a.session = p11scope_ebpf_common::SESSION_NONE;
    feed(&mut s, &mut t, [close_all_a]);
    assert_eq!(
        s.pending_at_end(),
        1,
        "close-all detaches but never drops a live tombstone"
    );
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    let mut join = ev(100, 90, 0, 5);
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    assert_eq!(s.semantic_evidence().async_orphans, 1);
    assert!(s.mechanisms().is_empty());
}

/// E20/H9-§2, exec reuse through the actual capture-wide
/// profile/trace reducer: an exec retires the old generation, so a
/// post-exec completion cannot adopt the pre-exec async record; a
/// post-exec re-issue of the same id value starts clean (no
/// tombstone from the dead record).
#[test]
fn e20_exec_reuse_cannot_adopt_pre_exec_async() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let (mut s, mut t, _) = setup(16);
    let old = key(90, 0);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    let mut init = ev(100, 90, 0, 1);
    init.rv = pkcs11_types::CkRv::PENDING.0;
    init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    init.mechanism = 0x101;
    feed(&mut s, &mut t, [init]);
    let mut get = ev(100, 90, 0, 4);
    get.target_function = target;
    get.async_value = 42;
    feed(&mut s, &mut t, [get]);
    assert_eq!(s.pending_at_end(), 1);
    assert!(s.has_process_state(old));

    // Same cookie, new exec: the tracker retires the old generation
    // (its open session closes with it).
    let mut complete = ev(100, 90, 1, 6);
    complete.target_function = target;
    complete.async_value = pkcs11_types::CkRv::OK.0;
    feed(&mut s, &mut t, [complete]);
    assert_eq!(
        s.semantic_evidence().async_orphans,
        1,
        "post-exec completion cannot adopt the retired record"
    );
    // The bump-retired detached id stays named in the end gap.
    assert_eq!(s.pending_at_end(), 1);
    assert!(!s.has_process_state(old), "exec retired the old key");
    assert_eq!(s.sessions().closed, 1, "the old open retired with it");
    assert!(s.mechanisms().is_empty(), "nothing published");

    // Re-issue under the new generation: the same id value starts a
    // clean record (the dead one left no tombstone).
    let new = semantics::ProcessKey::history(1, 90, 1, 100);
    feed(&mut s, &mut t, [ev(100, 90, 1, 0)]);
    let mut init = ev(100, 90, 1, 1);
    init.rv = pkcs11_types::CkRv::PENDING.0;
    init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    init.mechanism = 0x101;
    feed(&mut s, &mut t, [init]);
    let mut get = ev(100, 90, 1, 4);
    get.target_function = target;
    get.async_value = 42;
    feed(&mut s, &mut t, [get]);
    // One live detached id plus the retired one, both named.
    assert_eq!(s.pending_at_end(), 2);
    assert_eq!(s.semantic_evidence().async_duplicates, 0);
    let mut join = ev(100, 90, 1, 5);
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    let mut complete = ev(100, 90, 1, 6);
    complete.target_function = target;
    complete.async_value = pkcs11_types::CkRv::OK.0;
    feed(&mut s, &mut t, [complete]);
    // The live id completed; the retired one stays named.
    assert_eq!(s.pending_at_end(), 1);
    assert_eq!(
        s.semantic_evidence().async_orphans,
        1,
        "only the pre-exec completion orphaned"
    );
    assert!(s.has_process_state(new));
}

/// E20/H9-§2, persisted async through the actual capture-wide
/// reducer: GetID → Finalize → Initialize → Join → Complete. The
/// process's own finalize kills its detached ids; Initialize
/// resurrects nothing, so joining the old value orphans without
/// adopting a dead operation — while re-issuing the same value
/// fresh works cleanly.
#[test]
fn e20_persisted_async_value_reuse_after_finalize() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let (mut s, mut t, _) = setup(16);
    let a = key(90, 0);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    let mut init = ev(100, 90, 0, 1);
    init.rv = pkcs11_types::CkRv::PENDING.0;
    init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    init.mechanism = 0x101;
    feed(&mut s, &mut t, [init]);
    let mut get = ev(100, 90, 0, 4);
    get.target_function = target;
    get.async_value = 42;
    feed(&mut s, &mut t, [get]);
    assert_eq!(s.pending_at_end(), 1);

    // The process's own finalize kills its detached ids.
    let mut finalize = ev(100, 90, 0, 3);
    finalize.session = p11scope_ebpf_common::SESSION_NONE;
    feed(&mut s, &mut t, [finalize]);
    assert_eq!(s.pending_at_end(), 0);
    assert!(!s.has_process_state(a));

    // Re-initialize: rouses nothing.
    let initialize = ev(100, 90, 0, 10);
    feed(&mut s, &mut t, [initialize]);
    assert_eq!(s.pending_at_end(), 0);
    assert_eq!(
        s.cgroups()[&0].calls,
        5,
        "Initialize routed and counted, not dropped"
    );

    // Joining the old value orphans: no adoption of a dead operation.
    let mut open = ev(100, 90, 0, 0);
    open.session = 9;
    feed(&mut s, &mut t, [open]);
    let mut join = ev(100, 90, 0, 5);
    join.session = 9;
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    assert_eq!(s.semantic_evidence().async_orphans, 1);
    let mut complete = ev(100, 90, 0, 6);
    complete.session = 9;
    complete.target_function = target;
    feed(&mut s, &mut t, [complete]);
    assert_eq!(s.semantic_evidence().async_orphans, 2);
    assert!(s.mechanisms().is_empty(), "the dead id published nothing");

    // Re-issuing the same value fresh works cleanly.
    let mut init = ev(100, 90, 0, 1);
    init.session = 9;
    init.rv = pkcs11_types::CkRv::PENDING.0;
    init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    init.mechanism = 0x101;
    feed(&mut s, &mut t, [init]);
    let mut get = ev(100, 90, 0, 4);
    get.session = 9;
    get.target_function = target;
    get.async_value = 42;
    feed(&mut s, &mut t, [get]);
    assert_eq!(s.semantic_evidence().async_duplicates, 0);
    let mut join = ev(100, 90, 0, 5);
    join.session = 9;
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    let mut complete = ev(100, 90, 0, 6);
    complete.session = 9;
    complete.target_function = target;
    complete.async_value = pkcs11_types::CkRv::OK.0;
    feed(&mut s, &mut t, [complete]);
    assert_eq!(s.pending_at_end(), 0);
    assert_eq!(
        s.semantic_evidence().async_orphans,
        2,
        "only the dead-id join and completion orphaned"
    );
}

/// E20/H9-§2, the independently proven legitimate transfer: a join
/// from a process with no open session refuses (target failure, not
/// adoption), which is what makes the receiver's own open the
/// transfer's legitimacy proof.
#[test]
fn e20_transfer_without_receiver_open_refuses_without_adoption() {
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let (mut s, mut t, _) = setup(16);
    let a = key(90, 0);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    let mut init = ev(100, 90, 0, 1);
    init.rv = pkcs11_types::CkRv::PENDING.0;
    init.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    init.mechanism = 0x101;
    feed(&mut s, &mut t, [init]);
    let mut get = ev(100, 90, 0, 4);
    get.target_function = target;
    get.async_value = 42;
    feed(&mut s, &mut t, [get]);
    // B closes its only session: the join below arrives with no
    // open session to prove the receiver.
    feed(&mut s, &mut t, [ev(200, 20, 0, 8)]);
    let mut join = ev(200, 20, 0, 5);
    join.target_function = target;
    join.async_value = 42;
    feed(&mut s, &mut t, [join]);
    assert_eq!(s.semantic_evidence().async_target_failures, 1);
    assert_eq!(s.semantic_evidence().async_orphans, 0);
    assert_eq!(s.pending_at_end(), 1, "custody never moved");
    assert!(s.has_process_state(a));
    // The owner still completes its own operation cleanly.
    let mut complete = ev(100, 90, 0, 6);
    complete.target_function = target;
    complete.async_value = pkcs11_types::CkRv::OK.0;
    feed(&mut s, &mut t, [complete]);
    assert_eq!(s.pending_at_end(), 0);
    assert_eq!(s.semantic_evidence().async_orphans, 0);
}

/// Wide producer history (ADR identity-design P1.5): a producer tracker at
/// the ticket budget admits the 16,385th distinct task, fills to 262,144
/// with an exact admitted count, and refuses the 262,145th.
#[test]
fn producer_tracker_admits_past_16384_to_the_wide_budget() {
    let limit = p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as usize;
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut tracker = process::Tracker::for_producer(domain, limit);
    let mut admitted = 0usize;
    for cookie in 1..=262_145u64 {
        let image = ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        };
        #[allow(clippy::cast_possible_truncation)]
        let pid = cookie as u32;
        let (key, retired, _) = tracker.admit_history(1, pid, image, 0);
        assert!(retired.is_empty(), "cookie={cookie}");
        if key.is_some() {
            admitted += 1;
            assert_eq!(admitted as u64, cookie, "cookie={cookie}");
        } else {
            assert_eq!(cookie, 262_145, "first refusal must be past the budget");
        }
    }
    assert_eq!(admitted, 262_144);
}

/// The producer history bound is the ticket budget (ADR identity-design
/// Decision 4): one history slot per lifetime ticket, never less.
#[test]
fn producer_history_limit_is_the_ticket_budget() {
    assert_eq!(process::PRODUCER_HISTORY_LIMIT, 262_144);
    assert_eq!(
        process::PRODUCER_HISTORY_LIMIT,
        p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as usize
    );
}

// ---- Reviewer probes: failing-first exit-retire twins ----
// Each asserts the correct behaviour: a FORK-admitted reuse successor is
// spared (probe 1), a post-exec generation first admitted by a FORK is
// spared (probe 2), a leader exit with live threads keeps session
// continuity (probe 3), a fork+exec child frees every R10 entry on exit
// (probe 4), and an exit retire keeps naming pending gaps (probe 5).

#[test]
fn probe_fork_admitted_reuse_successor_is_spared() {
    // Real reducer seam: FORK records carry ts_ns 0 from BPF
    // (p11_link_emit_fork builds `..Event::default()`).
    let (mut s, mut t, _) = setup(64);
    let mut popen = ev(50, 80, 0, 0);
    popen.ts_ns = 10;
    let mut ocall = ev(100, 90, 0, 0);
    ocall.ts_ns = 100;
    feed(&mut s, &mut t, [popen, ocall]);
    let old = key(90, 0);
    assert!(s.has_process_state(old));
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let mut birth = ev(50, 80, 0, 0);
    birth.event_type = event_type::FORK;
    birth.session = 100;
    birth.child_image = ImageIdentity {
        task_cookie: 91,
        exec_id: 0,
    };
    birth.ts_ns = 0;
    feed(&mut s, &mut t, [birth]);
    let child = semantics::ProcessKey::history(1, 91, 0, 100);
    assert!(s.has_process_state(child), "child inherited the session");
    let closed_before = s.sessions().closed;
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    eprintln!(
        "PROBE1 due={due:?} closed {closed_before}->{} child_state={}",
        s.sessions().closed,
        s.has_process_state(child)
    );
    assert!(
        !due.contains(&child),
        "FORK-admitted reuse successor (live) was retired with the old generation"
    );
}

#[test]
fn probe_exec_bump_via_fork_spares_post_exec_generation() {
    let (mut s, mut t, _) = setup(64);
    let mut pre = ev(100, 90, 0, 0);
    pre.ts_ns = 100;
    feed(&mut s, &mut t, [pre]);
    // de_thread: the old leader exits at 200 while a non-leader execs.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    // First post-exec event is a FORK (ts 0), then a CALL opening session 8.
    let mut birth = ev(100, 90, 1, 0);
    birth.event_type = event_type::FORK;
    birth.session = 300;
    birth.child_image = ImageIdentity {
        task_cookie: 95,
        exec_id: 0,
    };
    birth.ts_ns = 0;
    let mut open8 = ev(100, 90, 1, 0);
    open8.session = 8;
    open8.ts_ns = 300;
    feed(&mut s, &mut t, [birth, open8]);
    let live = key(90, 1);
    assert!(s.has_process_state(live));
    let closed_before = s.sessions().closed;
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    eprintln!(
        "PROBE2 due={due:?} closed {closed_before}->{} live_state={}",
        s.sessions().closed,
        s.has_process_state(live)
    );
    assert!(
        !due.contains(&live),
        "post-exec live generation (first admitted by a ts-0 FORK) was retired by the pre-exec leader exit"
    );
}

#[test]
fn probe_leader_exit_with_live_threads_session_continuity() {
    let (mut s, mut t, _) = setup(64);
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    feed(&mut s, &mut t, [open7]);
    let k = key(90, 0);
    let p7 = s.session_pseudonym_process(k, 0, 7);
    // Leader thread exits (pthread_exit) at 200; workers keep running.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    // A worker opens session 8 at 300, then closes session 7 at 310.
    let mut open8 = ev(100, 90, 0, 0);
    open8.session = 8;
    open8.ts_ns = 300;
    let mut close7 = ev(100, 90, 0, 8);
    close7.ts_ns = 310;
    feed(&mut s, &mut t, [open8, close7]);
    let p8 = s.session_pseudonym_process(k, 0, 8);
    let v = s.sessions();
    eprintln!(
        "PROBE3 p7={p7:?} p8={p8:?} opened={} closed={} unmatched_closes={} counters={:?}",
        v.opened,
        v.closed,
        s.unmatched_closes(),
        t.exit_counters_for_test()
    );
    assert_ne!(
        p7, p8,
        "a reopened live process reuses a retired session's pseudonym"
    );
    assert_eq!(
        s.unmatched_closes(),
        0,
        "closing the retired session counts unmatched"
    );
}

#[test]
fn probe_fork_exec_child_exit_frees_every_r10_entry() {
    let (mut s, mut t, _) = setup(64);
    let mut popen = ev(50, 80, 0, 0);
    popen.ts_ns = 10;
    feed(&mut s, &mut t, [popen]);
    let mut birth = ev(50, 80, 0, 0);
    birth.event_type = event_type::FORK;
    birth.session = 300;
    birth.child_image = ImageIdentity {
        task_cookie: 95,
        exec_id: 0,
    };
    feed(&mut s, &mut t, [birth]);
    // The child execs and calls under the new image (exec bump).
    let mut ccall = ev(300, 95, 1, 0);
    ccall.session = 9;
    ccall.ts_ns = 100;
    feed(&mut s, &mut t, [ccall]);
    let r10_before = s.memory_lens().reduced.len;
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 300,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    let parent_alive = |pid: u32| pid == 50;
    let (_, dead, dead_rows, _) = s.memory_sample(&parent_alive);
    eprintln!(
        "PROBE4 r10 before={r10_before} after={} dead_procs={dead} r10_dead={}",
        s.memory_lens().reduced.len,
        dead_rows.reduced_dead.len
    );
    assert_eq!(
        dead_rows.reduced_dead.len, 0,
        "the exec-superseded generation's R10 entry stays dead-owned after the exit"
    );
}

#[test]
fn probe_exit_retire_keeps_pending_at_end() {
    let (mut s, mut t, _) = setup(64);
    let mut open = ev(100, 90, 0, 0);
    open.ts_ns = 100;
    let mut pending = ev(100, 90, 0, 2);
    pending.ts_ns = 101;
    pending.rv = pkcs11_types::CkRv::PENDING.0;
    feed(&mut s, &mut t, [open, pending]);
    let before = s.pending_at_end();
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    eprintln!(
        "PROBE5 pending_at_end before={before} after={}",
        s.pending_at_end()
    );
    assert_eq!(
        s.pending_at_end(),
        before,
        "exit retire silently removes an unresolved async call from the rendered pending_at_end gap"
    );
}

fn rv2_trace(
    s: &mut semantics::State,
    t: &mut process::Tracker,
    tracer: &mut trace::Tracer,
    out: &mut Vec<u8>,
    events: Vec<Event>,
) {
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    drain_trace_events_from(
        &mut drain,
        &mut None,
        s,
        t,
        &scope(),
        tracer,
        out,
        &mut true,
        &mut None::<Vec<u8>>,
        None,
    )
    .unwrap();
}

#[test]
fn rv2_trace_path_keeps_pseudonym_continuity() {
    // I-3 on the trace output path: the emitted line reduces through
    // Tracer::on_event_process_with_executable, not reduce_profile_event.
    let (mut s, mut t, _) = setup(64);
    let mut tracer = trace::Tracer::new(&plan());
    let mut out = Vec::new();
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    rv2_trace(&mut s, &mut t, &mut tracer, &mut out, vec![open7]);
    let k = key(90, 0);
    let p7 = s.session_pseudonym_process(k, 0, 7);
    let sticky = t.sticky_pseudonym_counter(k);
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    let mut open8 = ev(100, 90, 0, 0);
    open8.session = 8;
    open8.ts_ns = 300;
    rv2_trace(&mut s, &mut t, &mut tracer, &mut out, vec![open8]);
    let p8 = s.session_pseudonym_process(k, 0, 8);
    eprintln!(
        "RV2-T1 p7={p7:?} p8={p8:?} sticky_after_open7={sticky:?} lines={:?}",
        String::from_utf8_lossy(&out)
    );
    assert_ne!(
        p7, p8,
        "trace path relabels the reopened process's next session as a retired one"
    );
}

#[test]
fn rv2_exec_bump_session_numbering_matches_pre_b1() {
    // Pre-B1: an exec bump frees the old generation's counter, so the new
    // image's first session is #1. Detects the fix2 reseed-on-bump change.
    let (mut s, mut t, _) = setup(64);
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    feed(&mut s, &mut t, [open7]);
    let mut open8 = ev(100, 90, 1, 0);
    open8.session = 8;
    open8.ts_ns = 300;
    feed(&mut s, &mut t, [open8]);
    let p8 = s.session_pseudonym_process(key(90, 1), 0, 8);
    eprintln!("RV2-T2 post-exec first session pseudonym={p8:?}");
    assert_eq!(
        p8,
        Some(1),
        "exec bump now continues numbering instead of restarting at #1"
    );
}

#[test]
fn exit_retired_session_keeps_its_label_for_late_calls() {
    // M2: the tombstone keeps the pseudonym, so a surviving thread's
    // late call on a retired session still prints `sess#N`; the
    // operation itself is orphaned (bindings retired with the exit),
    // and a late close still matches silently, consuming the label.
    let (mut s, mut t, _) = setup(64);
    let mut tracer = trace::Tracer::new(&plan());
    let mut out = Vec::new();
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    feed(&mut s, &mut t, [open7]);
    let k = key(90, 0);
    assert_eq!(s.session_pseudonym_process(k, 0, 7), Some(1));
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    assert_eq!(s.session_pseudonym_process(k, 0, 7), Some(1));
    // A surviving thread's late operational call: still labeled, but
    // orphaned — and the trace line prints the retired label.
    let mut sign = ev(100, 90, 0, 2);
    sign.ts_ns = 300;
    rv2_trace(&mut s, &mut t, &mut tracer, &mut out, vec![sign]);
    assert_eq!(s.session_pseudonym_process(k, 0, 7), Some(1));
    assert_eq!(s.orphan_ops(), 1);
    let lines = String::from_utf8(out).unwrap();
    assert!(lines.contains("sess#1 C_Sign"), "{lines}");
    // A late close matches the tombstone silently, consuming the label.
    let mut close = ev(100, 90, 0, 8);
    close.ts_ns = 310;
    feed(&mut s, &mut t, [close]);
    assert_eq!(s.unmatched_closes(), 0);
    assert_eq!(s.sessions().closed, 1);
    assert_eq!(s.session_pseudonym_process(k, 0, 7), None);
}

#[test]
fn exec_bump_keeps_no_tombstones() {
    // M3: bump-retired sessions leave no tombstones — the old key
    // carries the superseded exec id and could never match — while
    // exit-retired sessions do (their label survives for late calls).
    let (mut s, mut t, _) = setup(64);
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    feed(&mut s, &mut t, [open7]);
    let mut bumped = ev(100, 90, 1, 0);
    bumped.session = 8;
    bumped.ts_ns = 200;
    feed(&mut s, &mut t, [bumped]);
    assert_eq!(s.memory_lens().retired_sessions.len, 0);
    assert_eq!(s.session_pseudonym_process(key(90, 0), 0, 7), None);
    // The exit path still tombstones: the new generation's label
    // survives its retire.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 300,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    assert_eq!(s.memory_lens().retired_sessions.len, 1);
    assert_eq!(s.session_pseudonym_process(key(90, 1), 0, 8), Some(1));
}

#[test]
fn late_event_rows_are_reaped_by_a_synthetic_exit() {
    // Gemini A, drain-driven: a late OPEN (ts at-or-before the exit
    // hook) admitted after its exit retired re-creates State rows; the
    // re-armed synthetic exit reaps them once the drain reads past its
    // stamp — R10, sessions and the counter all return to zero and the
    // session counts stay balanced. Fails while late rows leak: the
    // reopened session stays open with its R10 entry and counter.
    use crate::discovery::engine::Engine;
    let (mut s, mut t, _) = setup(64);
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    let mut drain = EventDrain::over_test_domain(
        crate::events::StagedEvents::with_caps(
            ScriptedRecords::events([open7], usize::MAX),
            1024,
            1024 * 1024,
        ),
        1,
    );
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    let old = key(90, 0);
    // Exit at hook 200, retired past the tap position via a trigger.
    let mut engine = Engine::empty_for_test();
    engine.note_exit_tap(100, 200);
    let stamp = crate::events::event_drain_positions(&drain).producer;
    transfer_exit_taps(&mut engine, &mut t, stamp);
    let mut trigger = ev(100, 90, 0, 7);
    trigger.ts_ns = 150;
    drain.source_mut().inner_mut().push_event(&trigger);
    drain.source_mut().stage(1, None);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert!(!s.has_process_state(old));
    assert_eq!(vector(&s), (1, 0, 1, 0, 1, 0));
    // A late OPEN (ts 150, at-or-before the hook) admits and reduces —
    // then its rows are reaped in the same drain's retire.
    let mut late = ev(100, 90, 0, 0);
    late.session = 8;
    late.ts_ns = 150;
    drain.source_mut().inner_mut().push_event(&late);
    drain.source_mut().stage(1, None);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(t.exit_counters_for_test(), (0, 0, 0, 1));
    assert_eq!(vector(&s), (2, 0, 2, 0, 1, 0));
    assert!(!s.has_process_state(old));
    let lens = s.memory_lens();
    assert_eq!(lens.reduced.len, 0, "late R10 entry leaked");
    assert_eq!(lens.open.len, 0, "late session leaked");
    assert_eq!(lens.next_pseudonym.len, 0, "late counter leaked");
    assert_eq!(t.pending_exit_taps_for_test(), 0);
}

#[test]
fn synthetic_exit_waits_for_drain_past_its_stamp() {
    // Gemini A, position-pinned: the synthetic exit is stamped with the
    // producer position current at the first retire after the late
    // admit, and reaps only once the drain reads past it. Direct
    // drive: admission plus matching only, with positions chosen by
    // hand. Fails while late admits arm nothing: the first retire
    // leaves no pending work and the rows are never reaped.
    let (mut s, mut t, _) = setup(64);
    let mut open7 = ev(100, 90, 0, 0);
    open7.ts_ns = 100;
    feed(&mut s, &mut t, [open7]);
    let k = key(90, 0);
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    assert!(!s.has_process_state(k));
    // Late admit (ts 150): counted, reseeded from the stash, and the
    // OPEN reduces — session 8 continues numbering at #2.
    let image = ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    let (admitted, retired, reseed) = t.admit_history(1, 100, image, 150);
    assert_eq!(admitted, Some(k));
    assert!(retired.is_empty());
    assert!(reseed);
    assert_eq!(t.exit_counters_for_test(), (0, 0, 0, 1));
    if reseed {
        reseed_reopened_pseudonym(&t, &mut s, k);
    }
    let mut late = ev(100, 90, 0, 0);
    late.session = 8;
    late.ts_ns = 150;
    assert!(s.observe_process(k, &late));
    assert_eq!(s.session_pseudonym_process(k, 0, 8), Some(2));
    assert!(s.has_process_state(k));
    // The first retire stamps the synthetic with its then-current
    // producer (1008); the drain has not read past it, so nothing is
    // due and the rows stay.
    let due = t.retire_exits_due(1000, 1008, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert!(due.is_empty(), "synthetic reaped before its stamp");
    assert!(s.has_process_state(k));
    assert_eq!(t.pending_exit_taps_for_test(), 1);
    // Past the stamp the synthetic matches and reaps: R10, session and
    // counter all freed, nothing pending.
    let due = t.retire_exits_due(1008, 1008, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert_eq!(due, std::collections::BTreeSet::from([k]));
    s.retire_processes(&due);
    assert!(!s.has_process_state(k));
    let lens = s.memory_lens();
    assert_eq!(lens.reduced.len, 0);
    assert_eq!(lens.open.len, 0);
    assert_eq!(lens.next_pseudonym.len, 0);
    assert_eq!(t.pending_exit_taps_for_test(), 0);
}
