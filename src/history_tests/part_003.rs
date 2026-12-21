
#[test]
fn retired_sessions_count_as_closed_declared_diff() {
    // B1 step-7 twin (declared correction): exit-retired sessions count
    // as closed, so `sessions.closed`, the session balance, and "N still
    // open" move — by exactly the retired sessions, and nothing else in
    // either the profile JSON or the text moves. Byte-diffs both renders
    // of the same capture with and without the exit retire. The exec
    // twin below declares the same for bumps: the old image's
    // unresolved rows stay named in `pending_at_end` (the honest value;
    // pre-B1 they vanished) while only the balance fields move.
    let (mut s, mut t, _) = setup(64);
    let mut first = ev(100, 90, 0, 0);
    first.ts_ns = 100;
    // The retired process also leaves an unresolved async call behind in
    // each gap map: a still-pending `C_Sign` on session 7, and a
    // detached async id minted from a second pending call on session 8.
    let mut staying = ev(100, 90, 0, 2);
    staying.ts_ns = 101;
    staying.rv = pkcs11_types::CkRv::PENDING.0;
    let mut second_session = ev(100, 90, 0, 0);
    second_session.session = 8;
    second_session.ts_ns = 102;
    let mut detached_call = ev(100, 90, 0, 2);
    detached_call.session = 8;
    detached_call.ts_ns = 103;
    detached_call.rv = pkcs11_types::CkRv::PENDING.0;
    let mut get_id = ev(100, 90, 0, 4);
    get_id.session = 8;
    get_id.ts_ns = 104;
    get_id.target_function = crate::kinds::function_id("C_Sign").unwrap();
    get_id.async_value = 42;
    let mut second = ev(101, 91, 0, 0);
    second.ts_ns = 100;
    feed(
        &mut s,
        &mut t,
        [
            first,
            staying,
            second_session,
            detached_call,
            get_id,
            second,
        ],
    );
    assert_eq!(s.memory_lens().pending.len, 1);
    assert_eq!(s.memory_lens().detached.len, 1);
    assert_eq!(s.pending_at_end(), 2);
    let render_json = |state: &semantics::State| {
        let mut ev = crate::render::tests::evidence();
        // Production wires the live gap count into the evidence
        // (`evidence_for`); the fixture does the same so the declared
        // diff covers it.
        ev.pending_at_end = state.pending_at_end();
        ev.verdict();
        crate::render::profile_json(
            &[],
            crate::render::VersionedEvidence::wrap(&ev),
            state,
            &crate::render::CaptureMeta {
                started: "t0",
                ended: "t1",
                kernel: "6.8.0",
                policy: CapturePolicy::Allowlisted,
                scope: "system",
                caller: None,
                ring_bytes: p11scope_ebpf_common::RING_BYTES,
                drain_interval_ms: 1000,
            },
            false,
        )
    };
    let render_text = |state: &semantics::State| {
        let mut ev = crate::render::tests::evidence();
        ev.verdict();
        crate::render::live_scoped_with_verbosity_and_sessions(
            &[],
            &ev,
            std::time::Duration::from_secs(60),
            "provider",
            "profile",
            CapturePolicy::Allowlisted,
            "system",
            state.mechanisms(),
            crate::cli::TextVerbosity::Concise,
            &state.sessions(),
            state.logins(),
        )
    };
    let json_before = render_json(&s);
    let text_before = render_text(&s);
    // Exit-retire the first process past a future stamp.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    s.retire_processes(&due);
    let json_after = render_json(&s);
    let text_after = render_text(&s);
    // The JSON moves in exactly the two session-balance fields, by
    // exactly the two retired sessions — the pending and detached gaps
    // stay named through the retire, so `pending_at_end` never appears.
    let mut diffs = Vec::new();
    json_diffs(&json_before, &json_after, String::new(), &mut diffs);
    diffs.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        diffs,
        vec![
            (
                "sessions.balance".to_string(),
                serde_json::json!(3),
                serde_json::json!(1),
            ),
            (
                "sessions.closed".to_string(),
                serde_json::json!(0),
                serde_json::json!(2),
            ),
        ]
    );
    // The text moves in exactly the sessions line, by the same session.
    let before_lines: Vec<&str> = text_before.lines().collect();
    let after_lines: Vec<&str> = text_after.lines().collect();
    assert_eq!(before_lines.len(), after_lines.len());
    let line_diffs: Vec<(usize, &str, &str)> = before_lines
        .iter()
        .zip(after_lines.iter())
        .enumerate()
        .filter(|(_, (left, right))| left != right)
        .map(|(index, (left, right))| (index, *left, *right))
        .collect();
    assert_eq!(line_diffs.len(), 1, "only the sessions line moves");
    let (_, left, right) = line_diffs[0];
    assert!(
        left.contains("3 still open"),
        "before names three open sessions: {left}"
    );
    assert!(
        right.contains("1 still open"),
        "after names one open session: {right}"
    );

    // Exec twin: one process with two open sessions plus a pending and
    // a detached row; the bump retires the old image through the same
    // batch sweep. The end gap keeps naming both rows (2 before, 2
    // after — pre-B1 the bump dropped them to 0), so `pending_at_end`
    // never appears in the diff, and the new image restarts at #1. The
    // bump event itself is one more observed call opening one more
    // session, so those two counters move as well.
    let (mut s2, mut t2, _) = setup(64);
    let mut first = ev(100, 90, 0, 0);
    first.ts_ns = 100;
    let mut staying = ev(100, 90, 0, 2);
    staying.ts_ns = 101;
    staying.rv = pkcs11_types::CkRv::PENDING.0;
    let mut second_session = ev(100, 90, 0, 0);
    second_session.session = 8;
    second_session.ts_ns = 102;
    let mut detached_call = ev(100, 90, 0, 2);
    detached_call.session = 8;
    detached_call.ts_ns = 103;
    detached_call.rv = pkcs11_types::CkRv::PENDING.0;
    let mut get_id = ev(100, 90, 0, 4);
    get_id.session = 8;
    get_id.ts_ns = 104;
    get_id.target_function = crate::kinds::function_id("C_Sign").unwrap();
    get_id.async_value = 42;
    feed(
        &mut s2,
        &mut t2,
        [first, staying, second_session, detached_call, get_id],
    );
    assert_eq!(s2.pending_at_end(), 2);
    let exec_json_before = render_json(&s2);
    let exec_text_before = render_text(&s2);
    let mut bumped = ev(100, 90, 1, 0);
    bumped.session = 9;
    bumped.ts_ns = 200;
    feed(&mut s2, &mut t2, [bumped]);
    assert_eq!(
        s2.pending_at_end(),
        2,
        "bump-retired rows stay named in the end gap"
    );
    assert_eq!(
        s2.session_pseudonym_process(key(90, 1), 0, 9),
        Some(1),
        "the new image restarts numbering at #1"
    );
    let exec_json_after = render_json(&s2);
    let exec_text_after = render_text(&s2);
    let mut exec_diffs = Vec::new();
    json_diffs(
        &exec_json_before,
        &exec_json_after,
        String::new(),
        &mut exec_diffs,
    );
    exec_diffs.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        exec_diffs,
        vec![
            (
                "cgroups[0].calls".to_string(),
                serde_json::json!(5),
                serde_json::json!(6),
            ),
            (
                "sessions.balance".to_string(),
                serde_json::json!(2),
                serde_json::json!(1),
            ),
            (
                "sessions.closed".to_string(),
                serde_json::json!(0),
                serde_json::json!(2),
            ),
            (
                "sessions.opened".to_string(),
                serde_json::json!(2),
                serde_json::json!(3),
            ),
        ]
    );
    let exec_before_lines: Vec<&str> = exec_text_before.lines().collect();
    let exec_after_lines: Vec<&str> = exec_text_after.lines().collect();
    assert_eq!(exec_before_lines.len(), exec_after_lines.len());
    let exec_line_diffs: Vec<(usize, &str, &str)> = exec_before_lines
        .iter()
        .zip(exec_after_lines.iter())
        .enumerate()
        .filter(|(_, (left, right))| left != right)
        .map(|(index, (left, right))| (index, *left, *right))
        .collect();
    assert_eq!(exec_line_diffs.len(), 1, "only the sessions line moves");
    let (_, exec_left, exec_right) = exec_line_diffs[0];
    assert!(
        exec_left.contains("2 still open"),
        "before names two open sessions: {exec_left}"
    );
    assert!(
        exec_right.contains("1 still open"),
        "after names one open session: {exec_right}"
    );
}

#[test]
fn churned_processes_free_all_dead_owned_rows_on_exit() {
    // B1 step-8 fixture: eight short-lived processes churn through one
    // drain — each opening a session, starting an op, and leaving a
    // pending call — then all exit. The A0 dead-owned lens proves the
    // effect: before the exits drain, every R12 row reads dead-owned;
    // after, no process owns rows and every dead count returns to zero.
    let (mut s, mut t, _) = setup(64);
    let mut events = Vec::new();
    for i in 0..8u32 {
        let pid = 1000 + i;
        let cookie = u64::from(100 + i);
        let mut open = ev(pid, cookie, 0, 0);
        open.ts_ns = 100;
        let mut init = ev(pid, cookie, 0, 1);
        init.ts_ns = 101;
        init.capture = capture::MECHANISM_VALUE;
        init.mechanism = 1;
        let mut pending = ev(pid, cookie, 0, 2);
        pending.ts_ns = 102;
        pending.rv = pkcs11_types::CkRv::PENDING.0;
        events.extend([open, init, pending]);
    }
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(vector(&s), (8, 0, 0, 8, 8, 8));
    // Every test pid reads dead: all rows are dead-owned before retire.
    let all_dead = |_: u32| false;
    let (live, dead, dead_rows, _) = s.memory_sample(&all_dead);
    assert_eq!((live, dead), (0, 8));
    assert_eq!(dead_rows.reduced_dead.len, 8);
    assert_eq!(dead_rows.open_dead.len, 8);
    assert_eq!(dead_rows.active_ops_dead.len, 8);
    assert_eq!(dead_rows.next_pseudonym_dead.len, 8);
    assert_eq!(dead_rows.pending_dead.len, 8);
    // All eight exit; the transfer stamps the producer, and one more
    // drain past the stamp retires every generation.
    t.note_exit_taps(
        (0..8u32).map(|i| crate::history::ExitTap {
            pid: 1000 + i,
            hook_ts_ns: 200,
        }),
        crate::events::event_drain_positions(&drain).producer,
    );
    let mut trigger = ev(1000, 100, 0, 7);
    trigger.ts_ns = 150;
    drain.source_mut().push_event(&trigger);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    // Everything freed: no owners remain, every dead count is zero,
    // every session counted closed, no exit gap fired.
    let (live, dead, dead_rows, _) = s.memory_sample(&all_dead);
    assert_eq!((live, dead), (0, 0));
    for (name, len) in [
        ("R10", dead_rows.reduced_dead.len),
        ("open", dead_rows.open_dead.len),
        ("active_ops", dead_rows.active_ops_dead.len),
        ("next_pseudonym", dead_rows.next_pseudonym_dead.len),
        ("find_active", dead_rows.find_active_dead.len),
        ("pending", dead_rows.pending_dead.len),
        ("detached", dead_rows.detached_dead.len),
        (
            "inherited_ambiguous",
            dead_rows.inherited_ambiguous_dead.len,
        ),
    ] {
        assert_eq!(len, 0, "no dead-owned {name} rows remain");
    }
    let lens = s.memory_lens();
    for (name, len) in [
        ("R10", lens.reduced.len),
        ("open", lens.open.len),
        ("active_ops", lens.active_ops.len),
        ("next_pseudonym", lens.next_pseudonym.len),
        ("pending", lens.pending.len),
    ] {
        assert_eq!(len, 0, "no {name} rows remain at all");
    }
    assert_eq!(s.sessions().closed, 8);
    assert_eq!(t.exit_counters_for_test(), (0, 0, 0, 0));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
}

#[test]
fn churned_fork_exec_processes_free_all_dead_owned_rows_on_exit() {
    // Fork+exec churn twin: eight children are forked, exec (the bump
    // retires the pre-exec generation through the batch path, freeing
    // its R10 entry), open a session, start an op and leave a pending
    // call, then all exit. After the exits drain, no dead-owned row
    // remains in any map: the parent keeps its own live rows only, and
    // the eight unfinished async calls stay named in `pending_at_end`.
    // Fails while exec bumps retire through the single path: the
    // superseded generations' R10 entries stay dead-owned.
    let (mut s, mut t, _) = setup(64);
    let mut popen = ev(50, 80, 0, 0);
    popen.ts_ns = 10;
    feed(&mut s, &mut t, [popen]);
    let mut births = Vec::new();
    for i in 0..8u32 {
        let mut birth = ev(50, 80, 0, 0);
        birth.event_type = event_type::FORK;
        birth.session = u64::from(1000 + i);
        birth.child_image = ImageIdentity {
            task_cookie: u64::from(100 + i),
            exec_id: 0,
        };
        births.push(birth);
    }
    feed(&mut s, &mut t, births);
    let mut events = Vec::new();
    for i in 0..8u32 {
        let pid = 1000 + i;
        let cookie = u64::from(100 + i);
        let mut open = ev(pid, cookie, 1, 0);
        open.ts_ns = 100;
        let mut init = ev(pid, cookie, 1, 1);
        init.ts_ns = 101;
        init.capture = capture::MECHANISM_VALUE;
        init.mechanism = 1;
        let mut pending = ev(pid, cookie, 1, 2);
        pending.ts_ns = 102;
        pending.rv = pkcs11_types::CkRv::PENDING.0;
        events.extend([open, init, pending]);
    }
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    // Eight inherited sessions (one per fork) plus eight own opens; the
    // exec bumps already closed the eight inherited ones.
    assert_eq!(s.sessions().closed, 8);
    t.note_exit_taps(
        (0..8u32).map(|i| crate::history::ExitTap {
            pid: 1000 + i,
            hook_ts_ns: 200,
        }),
        crate::events::event_drain_positions(&drain).producer,
    );
    let mut trigger = ev(50, 80, 0, 7);
    trigger.ts_ns = 150;
    drain.source_mut().push_event(&trigger);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    // Every child generation freed: the parent (pid 50) is the only live
    // owner left, nothing reads dead-owned, and each child's own session
    // counted closed on top of its bump-closed inherited one.
    let parent_alive = |pid: u32| pid == 50;
    let (live, dead, dead_rows, _) = s.memory_sample(&parent_alive);
    assert_eq!((live, dead), (1, 0));
    for (name, len) in [
        ("R10", dead_rows.reduced_dead.len),
        ("open", dead_rows.open_dead.len),
        ("active_ops", dead_rows.active_ops_dead.len),
        ("next_pseudonym", dead_rows.next_pseudonym_dead.len),
        ("find_active", dead_rows.find_active_dead.len),
        ("pending", dead_rows.pending_dead.len),
        ("detached", dead_rows.detached_dead.len),
        (
            "inherited_ambiguous",
            dead_rows.inherited_ambiguous_dead.len,
        ),
    ] {
        assert_eq!(len, 0, "no dead-owned {name} rows remain");
    }
    let lens = s.memory_lens();
    assert_eq!(lens.reduced.len, 1, "only the parent keeps R10");
    assert_eq!(lens.open.len, 1, "only the parent keeps a session");
    assert_eq!(lens.active_ops.len, 0);
    assert_eq!(
        lens.next_pseudonym.len, 1,
        "only the parent keeps a counter"
    );
    assert_eq!(lens.pending.len, 0);
    assert_eq!(s.sessions().closed, 16);
    assert_eq!(
        s.pending_at_end(),
        8,
        "the eight unfinished async calls stay named"
    );
    assert_eq!(t.exit_counters_for_test(), (0, 0, 0, 0));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
}

#[test]
fn history_cookie_fd_and_pid_changes_never_order_independent_producer_histories() {
    let (mut s, mut t, a) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    a.sample(100, Membership::Unavailable);
    feed(&mut s, &mut t, [ev(100, 91, 0, 0)]);
    assert_eq!(vector(&s), (2, 0, 0, 2, 2, 0));
    a.sample(
        100,
        Membership::Live {
            domain: 2,
            cookie: 90,
        },
    );
    feed(&mut s, &mut t, [ev(100, 90, 0, 7)]);
    a.sample(
        100,
        Membership::Live {
            domain: 1,
            cookie: 4,
        },
    );
    feed(&mut s, &mut t, [ev(100, 4, 9, 0)]);
    assert_eq!(vector(&s), (3, 0, 0, 3, 3, 0));
    a.bind(100, 900);
    feed(&mut s, &mut t, [ev(100, 900, 0, 0)]);
    assert_eq!(vector(&s), (4, 0, 0, 4, 4, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    apply_confirmed_retirement(&mut t, &mut s, key(90, 0));
    apply_confirmed_retirement(&mut t, &mut s, key(90, 0));
    assert_eq!(vector(&s), (4, 0, 1, 3, 4, 0));
    assert!(s.session_pseudonym_process(key(4, 9), 0, 7).is_some());
}

#[test]
fn history_nonactivating_state_and_tuple_domains_do_not_alias() {
    let mut s = semantics::State::new(&plan());
    let a = key(90, 0);
    let b = semantics::ProcessKey::history(2, 90, 0, 100);
    s.observe_process(a, &ev(100, 90, 0, 0));
    s.observe_process(b, &ev(100, 90, 0, 0));
    s.observe_process(a, &ev(100, 90, 0, 7));
    assert_eq!(vector(&s), (2, 0, 0, 2, 2, 0));
    s.retire_process(a);
    assert!(s.session_pseudonym_process(b, 0, 7).is_some());
    assert_eq!(vector(&s), (2, 0, 1, 1, 2, 0));
    assert_eq!(key(90, 0), semantics::ProcessKey::history(1, 90, 0, 999));
    // Direct reducer isolation is independent of the registry's exec sweep.
    // Removing the exec component of equality must fail this real-map oracle.
    let mut isolated = semantics::State::new(&plan());
    isolated.observe_process(key(90, 0), &ev(100, 90, 0, 0));
    isolated.observe_process(key(90, 1), &ev(100, 90, 1, 0));
    assert_eq!(vector(&isolated), (2, 0, 0, 2, 2, 0));
    isolated.retire_process(key(90, 0));
    assert!(
        isolated
            .session_pseudonym_process(key(90, 1), 0, 7)
            .is_some()
    );
}

#[test]
fn history_old_init_and_detached_state_cannot_enrich_successor_or_late_fork() {
    let (mut s, mut t, _) = setup(16);
    let mut init = ev(100, 90, 0, 1);
    init.capture = capture::MECHANISM_VALUE;
    init.mechanism = 1;
    let mut pending = ev(100, 90, 0, 2);
    pending.rv = pkcs11_types::CkRv::PENDING.0;
    let mut get = ev(100, 90, 0, 4);
    get.target_function = crate::kinds::function_id("C_Sign").unwrap();
    get.async_value = 123;
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), init, pending, get]);
    assert_eq!(s.pending_at_end(), 1);
    assert_eq!(s.mechanisms()[&1].calls, 1);
    feed(&mut s, &mut t, [ev(100, 90, 1, 0), ev(100, 90, 1, 2)]);
    // The bump-retired detached id stays named in the end gap; the
    // successor still adopts nothing from it.
    assert_eq!(vector(&s), (2, 0, 1, 1, 1, 1));
    assert_eq!(s.mechanisms()[&1].calls, 1);
    feed(&mut s, &mut t, [init]);
    assert_eq!(s.mechanisms()[&1].calls, 1);
    // Birth after the child's own CALL cannot retroactively inherit.
    feed(&mut s, &mut t, [ev(200, 20, 0, 7)]);
    let mut birth = ev(100, 90, 1, 0);
    birth.event_type = event_type::FORK;
    birth.session = 200;
    birth.child_image = ImageIdentity {
        task_cookie: 20,
        exec_id: 0,
    };
    feed(&mut s, &mut t, [birth]);
    assert_eq!(s.sessions().inherited, 0);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 2);
    birth.image.exec_id = 0;
    feed(&mut s, &mut t, [birth]);
    assert_eq!(s.sessions().inherited, 0);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 3);
}

/// AR-13 / AC-01. Old INIT/FORK records arriving after a replacement process
/// generation reach the real profile consumers (`observe_fork` and
/// `identify_tracked`, through `drain_profile_events`) and are refused on the
/// producer-authenticated `(domain, task_cookie, exec_id)` identity alone:
/// only count-only evidence is retained and no semantic state crosses the
/// generation boundary. Two replacements are exercised: the same task after
/// exec (cookie 90, exec 1) and a different task reusing pid 100 (cookie 91).
/// The pid-keyed stat/pidfd acquisition table (`Tracker::identify`) is never
/// consulted, and FORK `ts_ns`, which the producer leaves at zero, plays no
/// part in admission.
#[test]
fn ar13_delayed_init_and_fork_admit_only_to_the_authenticated_generation() {
    let (mut s, mut t, _) = setup(16);
    let mut init = ev(100, 90, 0, 1);
    init.capture = capture::MECHANISM_VALUE;
    init.mechanism = 1;
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), init]);
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    assert_eq!(s.mechanisms()[&1].calls, 1);
    assert!(s.has_process_state(key(90, 0)));

    // Replacement 1: the same task after exec. The old generation is retired
    // in band; nothing is carried into exec 1.
    feed(&mut s, &mut t, [ev(100, 90, 1, 0)]);
    assert!(!s.has_process_state(key(90, 0)));
    assert!(s.has_process_state(key(90, 1)));
    // Replacement 2: a different task reusing pid 100.
    feed(&mut s, &mut t, [ev(100, 91, 0, 0)]);
    assert_eq!(vector(&s), (3, 0, 1, 2, 2, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    let counted = s.cgroups()[&0].calls;

    // Delayed old INIT and delayed old FORK, both stamped with the retired
    // generation (cookie 90, exec 0). A fresh-looking timestamp cannot rescue
    // an old generation: identity decides, not time.
    let child = semantics::ProcessKey::history(1, 20, 0, 200);
    let mut old_fork = ev(100, 90, 0, 0);
    old_fork.event_type = event_type::FORK;
    old_fork.session = 200;
    old_fork.child_image = ImageIdentity {
        task_cookie: 20,
        exec_id: 0,
    };
    old_fork.ts_ns = u64::MAX;
    feed(&mut s, &mut t, [init, old_fork]);
    assert_eq!(s.mechanisms()[&1].calls, 1, "old INIT enriched a successor");
    assert_eq!(
        s.sessions().inherited,
        0,
        "old FORK inherited into a successor"
    );
    assert!(s.session_pseudonym_process(child, 0, 7).is_none());
    assert_eq!(s.semantic_evidence().semantic_history_drops, 2);
    assert_eq!(
        s.cgroups()[&0].calls,
        counted + 1,
        "rejected CALL not counted"
    );
    assert_eq!(s.semantic_evidence().fork_state_ambiguities, 0);
    assert_eq!(vector(&s), (3, 0, 1, 2, 2, 0));
    assert!(s.has_process_state(key(90, 1)));
    assert!(s.has_process_state(key(91, 0)));

    // A FORK naming a child that already made its own CALL is refused too:
    // birth is one-shot and precedes every child CALL.
    feed(&mut s, &mut t, [ev(201, 21, 0, 7)]);
    let mut late_fork = ev(100, 90, 1, 0);
    late_fork.event_type = event_type::FORK;
    late_fork.session = 201;
    late_fork.child_image = ImageIdentity {
        task_cookie: 21,
        exec_id: 0,
    };
    feed(&mut s, &mut t, [late_fork]);
    assert_eq!(s.sessions().inherited, 0);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 3);

    // The consumers never touched the pid-keyed acquisition table. The
    // tripwire holds because production trackers use `for_producer` with
    // pidfd_limit == 0, so any nonzero evidence means the pid table has
    // been re-wired. Positive control: one direct acquisition for the
    // same pid is visible there.
    assert_eq!(t.evidence(), process::TrackingEvidence::default());
    t.identify(100);
    assert_ne!(t.evidence(), process::TrackingEvidence::default());

    // FORK ts_ns is never written by the producer; an authentic first FORK is
    // admitted identically at zero, at the maximum, and older than the
    // parent's own CALL.
    for ts_ns in [0, u64::MAX, 1] {
        let (mut s, mut t, _) = setup(16);
        let mut opened = ev(100, 90, 0, 0);
        opened.ts_ns = 1_000;
        let mut birth = old_fork;
        birth.ts_ns = ts_ns;
        feed(&mut s, &mut t, [opened, birth]);
        assert_eq!(s.sessions().inherited, 1, "ts_ns={ts_ns}");
        assert!(s.session_pseudonym_process(child, 0, 7).is_some());
        assert_eq!(
            s.semantic_evidence().semantic_history_drops,
            0,
            "ts_ns={ts_ns}"
        );
    }
}

/// AR-13 defense in depth. `Registry::mark_call` was the one mutator that did
/// not authenticate its key. Its sole production caller (`identify_tracked`)
/// passes the key `admit` returned two statements earlier, so the gap is not
/// reachable through the consumers; the registry API is closed regardless, so
/// a CALL mark stamped with a retired generation can never suppress the
/// successor generation's authentic first FORK.
#[test]
fn ar13_stale_generation_call_mark_cannot_suppress_successor_first_fork() {
    let child = |exec_id| semantics::ProcessKey::history(1, 20, exec_id, 200);
    let mut birth = ev(100, 90, 0, 0);
    birth.event_type = event_type::FORK;
    birth.session = 200;
    birth.child_image = ImageIdentity {
        task_cookie: 20,
        exec_id: 1,
    };
    for (mark, inherited) in [(None, 1), (Some(child(0)), 1), (Some(child(1)), 0)] {
        let (mut s, mut t, _) = setup(16);
        feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 7)]);
        // Task 20 execs: generation 1 is admitted with no CALL of its own.
        assert_eq!(
            t.admit_history(1, 200, birth.child_image, birth.ts_ns).0,
            Some(child(1))
        );
        if let Some(key) = mark {
            t.history_call(key);
        }
        feed(&mut s, &mut t, [birth]);
        assert_eq!(s.sessions().inherited, inherited, "mark={mark:?}");
    }
}

#[test]
fn history_authentic_reaped_first_trace_has_semantics_without_raw_identity_output() {
    let (mut s, mut t, a) = setup(16);
    a.sample(100, Membership::Exited);
    let mut event = ev(100, 90, 0, 0);
    event.capture |= capture::MECHANISM_VALUE;
    event.mechanism = 1;
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events([event], 1), 1);
    let mut tracer = trace::Tracer::new(&plan());
    let mut out = Vec::new();
    let mut file = None::<Vec<u8>>;
    drain_trace_events_from(
        &mut drain,
        &mut None,
        &mut s,
        &mut t,
        &scope(),
        &mut tracer,
        &mut out,
        &mut true,
        &mut file,
        None,
    )
    .unwrap();
    assert_eq!(tracer.raw_calls(), 1);
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    let line = String::from_utf8(out).unwrap();
    assert!(line.contains("C_OpenSession"));
    assert!(line.contains("sess#"));
    // Admitted metadata is allowed; raw identity remains private.
    assert!(!line.contains("task_cookie"));
    assert!(!line.contains("exec_id"));
}

#[test]
fn history_terminal_tail_precedes_confirmation_and_late_closed_record_is_loss() {
    let (mut s, mut t, a) = setup(16);
    let mut pending = ev(200, 20, 0, 2);
    pending.rv = pkcs11_types::CkRv::PENDING.0;
    feed(
        &mut s,
        &mut t,
        [ev(100, 90, 0, 0), ev(200, 20, 0, 0), pending],
    );
    assert_eq!(vector(&s), (2, 0, 0, 2, 2, 1));
    feed(&mut s, &mut t, []);
    assert!(t.poll_exited().is_empty());
    assert_eq!(vector(&s), (2, 0, 0, 2, 2, 1));
    let mut drain = EventDrain::over_test_domain(
        ScriptedRecords::events([ev(100, 90, 0, 7), ev(100, 90, 0, 0)], 2),
        1,
    );
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), Some(1)).unwrap();
    assert_eq!(drain.source().remaining(), 1);
    a.sample(100, Membership::Exited);
    assert!(t.poll_exited().is_empty());
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(vector(&s), (3, 0, 1, 2, 2, 1));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    // Only now inject explicit confirmation. No real cursor is claimed here.
    apply_confirmed_retirement(&mut t, &mut s, key(90, 0));
    assert_eq!(vector(&s), (3, 0, 2, 1, 2, 1));
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    assert_eq!(vector(&s), (3, 0, 2, 1, 2, 1));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 1);
}

#[test]
fn history_trace_max_events_and_output_failure_still_reduce_finite_tail() {
    for fail in [false, true] {
        let (mut s, mut t, _) = setup(16);
        let mut tracer = trace::Tracer::new(&plan());
        let mut drain = EventDrain::over_test_domain(
            ScriptedRecords::events([ev(100, 90, 0, 0), ev(100, 90, 1, 0), ev(100, 90, 0, 0)], 3),
            1,
        );
        let mut remaining = Some(1);
        let mut out = Vec::new();
        let mut file = fail.then_some(Fails);
        let result = drain_trace_events_from(
            &mut drain,
            &mut remaining,
            &mut s,
            &mut t,
            &scope(),
            &mut tracer,
            &mut out,
            &mut true,
            &mut file,
            Some(1),
        );
        assert_eq!(result.is_err(), fail);
        let result = drain_trace_events_from(
            &mut drain,
            &mut remaining,
            &mut s,
            &mut t,
            &scope(),
            &mut tracer,
            &mut out,
            &mut true,
            &mut file,
            None,
        );
        assert_eq!(result.is_err(), fail);
        assert_eq!(vector(&s), (2, 0, 1, 1, 1, 0));
        assert_eq!(tracer.raw_calls(), 3);
        assert_eq!(s.semantic_evidence().semantic_history_drops, 1);
    }
}
struct Fails;
impl std::io::Write for Fails {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("history output failure"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn history_detached_join_cannot_cross_loaded_object_domains() {
    let mut s = semantics::State::new(&plan());
    let a = key(90, 0);
    let b = semantics::ProcessKey::history(2, 90, 0, 100);
    let opened = ev(100, 90, 0, 0);
    s.observe_process(a, &opened);
    s.observe_process(b, &opened);
    let mut pending = ev(100, 90, 0, 2);
    pending.rv = pkcs11_types::CkRv::PENDING.0;
    let mut get = ev(100, 90, 0, 4);
    get.target_function = crate::kinds::function_id("C_Sign").unwrap();
    get.async_value = 123;
    let mut join = get;
    join.slot = 5;
    s.observe_process(a, &pending);
    s.observe_process(a, &get);
    s.observe_process(b, &join);
    s.retire_process(a);
    assert_eq!(
        s.pending_at_end(),
        0,
        "foreign domain must not adopt custody"
    );
    assert_eq!(s.semantic_evidence().async_orphans, 1);
    // Equal IDs can coexist too; publishing B's ID cannot overwrite A's.
    let mut separate = semantics::State::new(&plan());
    for process in [a, b] {
        separate.observe_process(process, &opened);
        separate.observe_process(process, &pending);
        separate.observe_process(process, &get);
    }
    assert_eq!(separate.pending_at_end(), 2);
    separate.retire_process(a);
    assert_eq!(separate.pending_at_end(), 1);
}

#[test]
fn history_finite_membership_refuses_new_tasks_but_never_forgets_empty_known_task() {
    let (mut s, mut t, a) = setup(1);
    feed(
        &mut s,
        &mut t,
        [ev(100, 90, 0, 7), ev(200, 20, 0, 0), ev(100, 90, 0, 0)],
    );
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 1);
    a.sample(100, Membership::Exited);
    assert!(t.poll_exited().is_empty());
    apply_confirmed_retirement(&mut t, &mut s, key(90, 0));
    a.sample(
        100,
        Membership::Live {
            domain: 1,
            cookie: 90,
        },
    );
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    assert_eq!(vector(&s), (1, 0, 1, 0, 1, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 3);
}

#[test]
fn history_detached_join_changes_exact_custody_before_retirement() {
    let (mut s, mut t, a) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0), ev(200, 20, 0, 0)]);
    let mut pending = ev(100, 90, 0, 2);
    pending.rv = pkcs11_types::CkRv::PENDING.0;
    let target = crate::kinds::function_id("C_Sign").unwrap();
    let mut get = ev(100, 90, 0, 4);
    get.target_function = target;
    get.async_value = 123;
    let mut join = ev(200, 20, 0, 5);
    join.target_function = target;
    join.async_value = 123;
    feed(&mut s, &mut t, [pending, get, join]);
    assert_eq!(s.pending_at_end(), 1);
    a.sample(100, Membership::Exited);
    assert!(t.poll_exited().is_empty());
    apply_confirmed_retirement(&mut t, &mut s, key(90, 0));
    assert_eq!(s.pending_at_end(), 1);
    a.sample(200, Membership::Exited);
    assert!(t.poll_exited().is_empty());
    apply_confirmed_retirement(
        &mut t,
        &mut s,
        semantics::ProcessKey::history(1, 20, 0, 200),
    );
    assert_eq!(s.pending_at_end(), 0);
    assert_eq!(s.sessions().closed, 2);
}

#[test]
fn domain_boundary_unbound_drain_has_no_history_authority() {
    let (mut s, mut t, _) = setup(16);
    let mut drain = EventDrain::over(ScriptedRecords::events([ev(100, 90, 0, 0)], 1));
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(s.sessions().opened, 0);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 1);
}
