
type MembershipBindings = BTreeMap<u32, (Arc<OwnedFd>, Membership)>;

#[derive(Clone)]
pub(super) struct Adapter(Rc<RefCell<MembershipBindings>>);
impl TaskMembership for Adapter {
    fn candidate(&mut self, pid: u32) -> Option<Arc<OwnedFd>> {
        self.0.borrow().get(&pid).map(|(fd, _)| fd.clone())
    }
    fn sample(&mut self, original: &OwnedFd) -> Membership {
        self.0
            .borrow()
            .values()
            .find(|(fd, _)| fd.as_raw_fd() == original.as_raw_fd())
            .map_or(Membership::Unavailable, |(_, m)| *m)
    }
}
impl Adapter {
    pub(super) fn new() -> Self {
        Self(Rc::new(RefCell::new(BTreeMap::new())))
    }
    pub(super) fn bind(&self, pid: u32, cookie: u64) {
        let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        self.0
            .borrow_mut()
            .insert(pid, (Arc::new(fd), Membership::Live { domain: 1, cookie }));
    }
    fn sample(&self, pid: u32, sample: Membership) {
        self.0.borrow_mut().get_mut(&pid).unwrap().1 = sample;
    }
}
fn plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(
        [
            "C_OpenSession",
            "C_SignInit",
            "C_Sign",
            "C_Finalize",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
            "C_GetInfo",
            "C_CloseSession",
            "C_CloseAllSessions",
            // H9 E20: appended, so slots 0-9 never shift.
            "C_Initialize",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, name)| crate::plan::Slot {
            index: index as u32,
            descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: index as u64 * 16,
            names: vec![name.into()],
            aliased: false,
            semantics: crate::kinds::descriptor(name).unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: true,
            module_ids: vec![crate::plan::ModuleId(0)],
        })
        .collect(),
    )
}
fn ev(pid: u32, cookie: u64, exec_id: u64, slot: u32) -> Event {
    Event {
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id,
        },
        event_type: event_type::CALL,
        pid_tgid: u64::from(pid) << 32,
        session: 7,
        slot_id: 3,
        slot,
        capture: capture::OUTPUT_NON_NULL,
        ..Event::default()
    }
}
fn setup(limit: usize) -> (semantics::State, process::Tracker, Adapter) {
    let adapter = Adapter::new();
    adapter.bind(100, 90);
    adapter.bind(200, 20);
    let tracker = process::Tracker::with_membership(1, limit, limit, Box::new(adapter.clone()));
    (semantics::State::new(&plan()), tracker, adapter)
}
fn feed(
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    events: impl IntoIterator<Item = Event>,
) {
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    drain_profile_events(&mut drain, state, tracker, &scope(), None).unwrap();
    assert_eq!(drain.source().remaining(), 0);
}
fn scope() -> Scope {
    Scope::Cgroup {
        id: 0,
        path: "/".into(),
        dir: Arc::new(std::fs::File::open("/").unwrap()),
    }
}
fn vector(s: &semantics::State) -> (u64, u64, u64, u64, u64, u64) {
    let v = s.sessions();
    (
        v.opened,
        v.inherited,
        v.closed,
        v.opened
            .saturating_add(v.inherited)
            .saturating_sub(v.closed),
        v.peak_concurrent,
        s.pending_at_end(),
    )
}
fn key(cookie: u64, exec_id: u64) -> semantics::ProcessKey {
    semantics::ProcessKey::history(1, cookie, exec_id, 100)
}

#[test]
fn history_birth_fork_once_before_child_call_and_exact_death() {
    let (mut s, mut t, a) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    let mut birth = ev(100, 90, 0, 0);
    birth.event_type = event_type::FORK;
    birth.session = 200;
    birth.child_image = ImageIdentity {
        task_cookie: 20,
        exec_id: 0,
    };
    feed(&mut s, &mut t, [birth]);
    assert_eq!(vector(&s), (1, 1, 0, 2, 2, 0));
    assert!(
        s.session_pseudonym_process(semantics::ProcessKey::history(1, 20, 0, 200), 0, 7)
            .is_some()
    );
    feed(&mut s, &mut t, [birth]);
    assert_eq!(vector(&s), (1, 1, 0, 2, 2, 0));
    feed(&mut s, &mut t, [ev(200, 20, 0, 2), birth]);
    assert_eq!(vector(&s), (1, 1, 0, 2, 2, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 2);
    a.sample(100, Membership::Exited);
    assert!(t.poll_exited().is_empty());
    apply_confirmed_retirement(&mut t, &mut s, key(90, 0));
    assert_eq!(vector(&s), (1, 1, 1, 1, 2, 0));
    assert!(t.poll_exited().is_empty());
    assert_eq!(s.sessions().closed, 1);
    a.sample(200, Membership::Exited);
    assert!(t.poll_exited().is_empty());
    apply_confirmed_retirement(
        &mut t,
        &mut s,
        semantics::ProcessKey::history(1, 20, 0, 200),
    );
    assert_eq!(vector(&s), (1, 1, 2, 0, 2, 0));
}

#[test]
fn history_registry_exec_bump_clears_forked_latch() {
    // Internal state-contract test: an exec-id bump clears the current
    // image's inherited-fork latch; this is not a second authentic birth.
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut registry = crate::history::Registry::new(domain, 4);
    let parent = key(90, 0);
    let child = semantics::ProcessKey::history(1, 20, 0, 200);
    let child_image = ImageIdentity {
        task_cookie: 20,
        exec_id: 0,
    };
    assert_eq!(
        registry
            .admit(
                1,
                100,
                ImageIdentity {
                    task_cookie: 90,
                    exec_id: 0,
                },
                0,
            )
            .0,
        Some(parent)
    );
    assert_eq!(registry.admit(1, 200, child_image, 0).0, Some(child));
    assert!(registry.birth(parent, child));

    let current = semantics::ProcessKey::history(1, 20, 1, 200);
    assert_eq!(
        registry
            .admit(
                1,
                200,
                ImageIdentity {
                    task_cookie: 20,
                    exec_id: 1,
                },
                0,
            )
            .0,
        Some(current)
    );
    assert!(
        registry.birth(parent, current),
        "current image's forked latch must clear after exec-id bump"
    );
}

#[test]
fn history_same_cookie_exec_closes_before_open_and_late_old_never_reduces() {
    let (mut s, mut t, _) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    let mut pending = ev(100, 90, 0, 2);
    pending.rv = pkcs11_types::CkRv::PENDING.0;
    feed(&mut s, &mut t, [pending]);
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 1));
    feed(&mut s, &mut t, [ev(100, 90, 1, 0)]);
    // The bump retires through the batch path, so the old generation's
    // pending call stays named in the end gap instead of vanishing.
    assert_eq!(vector(&s), (2, 0, 1, 1, 1, 1));
    feed(
        &mut s,
        &mut t,
        [ev(100, 90, 0, 1), pending, ev(100, 90, 0, 0)],
    );
    assert_eq!(vector(&s), (2, 0, 1, 1, 1, 1));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 3);
    assert!(s.session_pseudonym_process(key(90, 1), 0, 7).is_some());
    feed(&mut s, &mut t, [ev(100, 90, 1, 3), ev(100, 90, 1, 0)]);
    assert_eq!(vector(&s), (3, 0, 2, 1, 1, 1));
}

#[test]
fn exit_tap_retires_by_kernel_time_and_spares_reuse_successor() {
    // B1 step-1 twin: a tapped exit retires the old generation's
    // maps by kernel time (`first_ts_ns` strictly before the hook),
    // frees its R10 entry with keys refunded, and spares a reused
    // pid's successor admitted after the exit; a `first_ts_ns ==
    // hook_ts_ns` tie retires nothing and counts the skip. Fails
    // while exit matching is unwired: nothing is due.
    let (mut s, mut t, _) = setup(64);
    let mut first = ev(100, 90, 0, 0);
    first.ts_ns = 100;
    let mut init = ev(100, 90, 0, 1);
    init.ts_ns = 101;
    init.capture = capture::MECHANISM_VALUE;
    init.mechanism = 1;
    feed(&mut s, &mut t, [first, init]);
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    let old = key(90, 0);
    assert!(s.has_process_state(old));
    assert_eq!(s.memory_lens().reduced.len, 1);
    // The old generation exits at hook 200; the transfer stamps a
    // future EVENTS producer position, so this twin drives the retire
    // mechanism directly (drain-driven retire is the step-3 twin).
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    assert_eq!(t.pending_exit_taps_for_test(), 1);
    // The pid is reused before the exit retires: the successor's
    // first CALL (ts 300, after the old exit) admits a new generation.
    let mut reborn = ev(100, 91, 0, 0);
    reborn.ts_ns = 300;
    let mut reborn_init = ev(100, 91, 0, 1);
    reborn_init.ts_ns = 301;
    reborn_init.capture = capture::MECHANISM_VALUE;
    reborn_init.mechanism = 1;
    feed(&mut s, &mut t, [reborn, reborn_init]);
    let successor = semantics::ProcessKey::history(1, 91, 0, 100);
    assert!(s.has_process_state(successor));
    assert_eq!(vector(&s), (2, 0, 0, 2, 2, 0));
    assert_eq!(s.memory_lens().active_ops.len, 2);
    // The drain reads past the tap position: the old generation's
    // maps are freed and its R10 entry is gone, while the successor's
    // rows are intact.
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert_eq!(due, std::collections::BTreeSet::from([old]));
    s.retire_processes(&due);
    assert!(!s.has_process_state(old));
    assert!(s.has_process_state(successor));
    assert_eq!(vector(&s), (2, 0, 1, 1, 2, 0));
    let lens = s.memory_lens();
    assert_eq!(lens.reduced.len, 1, "only the successor keeps R10");
    assert_eq!(lens.open.len, 1, "only the successor keeps a session");
    assert_eq!(lens.active_ops.len, 1, "only the successor keeps an op");
    assert_eq!(t.exit_counters_for_test(), (0, 0, 0, 0));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    // A first_ts_ns == hook_ts_ns tie retires neither generation and
    // counts the skip instead.
    let mut tied = ev(101, 92, 0, 0);
    tied.ts_ns = 200;
    feed(&mut s, &mut t, [tied]);
    let tied_key = semantics::ProcessKey::history(1, 92, 0, 101);
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 101,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert!(due.is_empty(), "ties never retire");
    assert!(s.has_process_state(tied_key));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    assert_eq!(t.exit_counters_for_test(), (1, 0, 0, 0));
    // Repeating a retire is safe: a duplicate tap for the same exit
    // re-collects nothing — the matched generation pruned from the pid
    // index on the first retire — so the batch frees nothing twice.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert!(due.is_empty(), "pruned generations never re-collect");
    let closed = s.sessions().closed;
    s.retire_processes(&due);
    assert_eq!(s.sessions().closed, closed, "no double close");
    assert!(s.has_process_state(successor));
    assert_eq!(t.exit_counters_for_test(), (1, 0, 0, 0));
}

#[test]
fn tie_exit_drops_immediately_with_single_count() {
    // F2 twin: a `first_ts_ns == hook_ts_ns` tie can never match on
    // retry, so the exit drops on the first position-passing drain
    // with its own named outcome (one tie count, no requeue, never
    // unmatched). Fails while ties retry: pending stays 1 and the tie
    // recounts, then miscounts as unmatched.
    let (mut s, mut t, _) = setup(64);
    let mut tied = ev(101, 92, 0, 0);
    tied.ts_ns = 200;
    feed(&mut s, &mut t, [tied]);
    let tied_key = semantics::ProcessKey::history(1, 92, 0, 101);
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 101,
            hook_ts_ns: 200,
        }],
        1000,
    );
    assert_eq!(t.pending_exit_taps_for_test(), 1);
    for drain in 1..=3 {
        let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
        assert!(due.is_empty(), "ties never retire (drain {drain})");
        assert_eq!(
            t.pending_exit_taps_for_test(),
            0,
            "tie drops on the first drain (drain {drain})"
        );
        assert_eq!(
            t.exit_counters_for_test(),
            (1, 0, 0, 0),
            "one tie, never unmatched (drain {drain})"
        );
    }
    assert!(
        s.has_process_state(tied_key),
        "tied rows are retained, never freed"
    );
}

#[test]
fn retire_waits_for_drain_past_tap_position() {
    // B1 step-3 twin: an exit tapped while a late CALL is still in
    // staging retires only after the drain reads past the tap-time
    // producer position — the CALL is admitted first, never
    // `reject_unadmitted` — and an unmatched exit retries two
    // position-passing drains, then drops with a counted gap. Fails
    // while the drains consume no exits: nothing ever retires.
    use crate::discovery::engine::Engine;
    let (mut s, mut t, _) = setup(64);
    let mut first = ev(100, 90, 0, 0);
    first.ts_ns = 100;
    let mut drain = EventDrain::over_test_domain(
        crate::events::StagedEvents::with_caps(
            ScriptedRecords::events([first], usize::MAX),
            1024,
            1024 * 1024,
        ),
        1,
    );
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    let old = key(90, 0);
    // A late CALL from the same process is staged but not yet
    // reduced when the exit is captured and transferred.
    let mut late = ev(100, 90, 0, 2);
    late.ts_ns = 150;
    drain.source_mut().inner_mut().push_event(&late);
    drain.source_mut().stage(1, None);
    let mut engine = Engine::empty_for_test();
    engine.note_exit_tap(100, 200);
    let stamp = crate::events::event_drain_positions(&drain).producer;
    transfer_exit_taps(&mut engine, &mut t, stamp);
    assert_eq!(t.pending_exit_taps_for_test(), 1);
    // A drain that reads nothing does not pass the tap position:
    // nothing retires.
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), Some(0)).unwrap();
    assert!(s.has_process_state(old));
    assert_eq!(t.pending_exit_taps_for_test(), 1);
    // The full drain reduces the staged CALL first — admitted, never
    // refused — and only then, past the tap position, retires.
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    assert!(!s.has_process_state(old));
    assert_eq!(vector(&s), (1, 0, 1, 0, 1, 0));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    // An exit with no matching task retries two position-passing
    // drains, then drops with the counted gap.
    engine.note_exit_tap(999, 300);
    let stamp = crate::events::event_drain_positions(&drain).producer;
    transfer_exit_taps(&mut engine, &mut t, stamp);
    for _ in 0..2 {
        drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
        assert_eq!(t.pending_exit_taps_for_test(), 1);
        assert_eq!(t.exit_counters_for_test(), (0, 0, 0, 0));
    }
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    assert_eq!(t.exit_counters_for_test(), (0, 1, 0, 0));
    // Strictly-past retire: the drain reads beyond the stamp while new
    // records keep arriving — due without waiting for quiet.
    let mut fresh = ev(200, 93, 0, 0);
    fresh.ts_ns = 100;
    drain.source_mut().inner_mut().push_event(&fresh);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), None).unwrap();
    let fresh_key = semantics::ProcessKey::history(1, 93, 0, 200);
    assert!(s.has_process_state(fresh_key));
    engine.note_exit_tap(200, 200);
    let stamp = crate::events::event_drain_positions(&drain).producer;
    transfer_exit_taps(&mut engine, &mut t, stamp);
    let mut next = ev(200, 93, 0, 7);
    next.ts_ns = 150;
    let mut later = ev(200, 93, 0, 7);
    later.ts_ns = 151;
    drain.source_mut().inner_mut().push_event(&next);
    drain.source_mut().inner_mut().push_event(&later);
    drain_profile_events(&mut drain, &mut s, &mut t, &scope(), Some(1)).unwrap();
    assert!(!s.has_process_state(fresh_key));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    assert_eq!(t.exit_counters_for_test(), (0, 1, 0, 0));
}

#[test]
fn exec_bump_resets_exit_matching_generation() {
    // Exit-matching generation twin: an exec-id bump resets the task's
    // first_ts_ns, so an exit older than the exec never retires the new
    // generation. Direct registry drive: admission plus matching only.
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut registry = crate::history::Registry::new(domain, 16);
    let image0 = ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    assert!(registry.admit(1, 100, image0, 100).0.is_some());
    let image1 = ImageIdentity {
        task_cookie: 90,
        exec_id: 1,
    };
    let (current, retired, _) = registry.admit(1, 100, image1, 250);
    assert!(current.is_some());
    assert_eq!(retired.len(), 1);
    // An exit hooked between the original admit and the exec matches
    // nothing: the live generation started after it.
    registry.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        8,
    );
    let due = registry.retire_exits_due(8, 8, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert!(due.is_empty(), "the post-exec generation is spared");
}

#[test]
fn pid_index_prune_shrinks_the_task_lens_bytes() {
    // Flat-index twin: matched exits prune their cookies from the pid
    // index and the index bytes ride the R9 row, so retiring tasks
    // shrinks the row's bytes while the task count itself never
    // shrinks; a reopen re-inserts and the bytes return. Direct
    // registry drive: admission, matching and lens only.
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut registry = crate::history::Registry::new(domain, 16);
    for cookie in [90u64, 91] {
        let image = ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        };
        assert!(registry.admit(1, 100, image, 100).0.is_some());
    }
    let before = registry.memory_tasks_row();
    assert_eq!(before.len, 2);
    registry.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        8,
    );
    let due = registry.retire_exits_due(8, 8, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert_eq!(due.len(), 2);
    let after = registry.memory_tasks_row();
    assert_eq!(after.len, 2, "tasks never evict");
    assert!(
        after.bytes < before.bytes,
        "pruned index bytes leave the row: {} -> {}",
        before.bytes,
        after.bytes
    );
    let image = ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    assert!(registry.admit(1, 100, image, 250).0.is_some());
    assert_eq!(registry.exit_counters_for_test(), (0, 0, 1, 0));
    let reopened = registry.memory_tasks_row();
    assert_eq!(reopened.len, 2);
    assert!(
        reopened.bytes > after.bytes && reopened.bytes < before.bytes,
        "re-insert restores one entry's bytes: {after:?} -> {reopened:?} -> {before:?}"
    );
}

#[test]
fn retired_cookie_reopens_and_clears_exit_timestamp() {
    // B1 step-4 twin: exit-retire never sets `closed`; an event on a
    // retired cookie with a timestamp after the exit reopens the task,
    // clears the exit timestamp, counts `exit_retire_reopened`, and is
    // never refused; an event timestamped at or before the exit counts
    // `exit_retire_late` and is still admitted — and its rows are then
    // reaped by the re-armed synthetic exit (admission is data-always,
    // retention is not). Fails while admission ignores the exit
    // timestamp: nothing reopens or counts late.
    let (mut s, mut t, _) = setup(64);
    let mut first = ev(100, 90, 0, 0);
    first.ts_ns = 100;
    feed(&mut s, &mut t, [first]);
    let cookie = key(90, 0);
    // Exit at hook 200, retired past a future stamp.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert_eq!(due, std::collections::BTreeSet::from([cookie]));
    s.retire_processes(&due);
    assert!(!s.has_process_state(cookie));
    // A thread CALL after the exit reopens: admitted, never refused,
    // and the exit timestamp clears.
    let mut thread = ev(100, 90, 0, 0);
    thread.ts_ns = 250;
    feed(&mut s, &mut t, [thread]);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    assert!(s.has_process_state(cookie));
    assert_eq!(t.exit_counters_for_test(), (0, 0, 1, 0));
    // With the timestamp cleared, an older event counts nothing late.
    let mut older = ev(100, 90, 0, 2);
    older.ts_ns = 150;
    feed(&mut s, &mut t, [older]);
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    assert_eq!(t.exit_counters_for_test(), (0, 0, 1, 0));
    // A second exit retires again; events at or before its hook count
    // late — twice proves the timestamp stays set — yet still admit.
    // Each late feed's end-of-drain retire then reaps the just-reduced
    // rows through the re-armed synthetic exit: no leak, and the late
    // count still proves the timestamp stayed set for both.
    t.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 300,
        }],
        1000,
    );
    let due = t.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert_eq!(due, std::collections::BTreeSet::from([cookie]));
    s.retire_processes(&due);
    assert!(!s.has_process_state(cookie));
    for ts in [250, 260] {
        let mut late = ev(100, 90, 0, 0);
        late.ts_ns = ts;
        feed(&mut s, &mut t, [late]);
    }
    assert_eq!(s.semantic_evidence().semantic_history_drops, 0);
    assert!(
        !s.has_process_state(cookie),
        "late rows are reaped by the synthetic exit"
    );
    assert_eq!(t.exit_counters_for_test(), (0, 0, 1, 2));
}

#[test]
fn trace_drain_retires_exits_like_profile() {
    // B1 step-5 twin: an exit tapped on the trace path retires through
    // the trace drain once past the tap position — State rows freed,
    // the exit timestamp set, `closed` never set. Fails while the trace
    // drain consumes no exits: nothing ever retires.
    use crate::discovery::engine::Engine;
    let (mut s, mut t, _) = setup(64);
    let mut first = ev(100, 90, 0, 0);
    first.ts_ns = 100;
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events([first], usize::MAX), 1);
    let mut tracer = trace::Tracer::new(&plan());
    let mut output = Vec::new();
    drain_trace_events_from(
        &mut drain,
        &mut None,
        &mut s,
        &mut t,
        &scope(),
        &mut tracer,
        &mut output,
        &mut true,
        &mut None::<Vec<u8>>,
        None,
    )
    .unwrap();
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    let old = key(90, 0);
    let mut engine = Engine::empty_for_test();
    engine.note_exit_tap(100, 200);
    let stamp = crate::events::event_drain_positions(&drain).producer;
    transfer_exit_taps(&mut engine, &mut t, stamp);
    drain_trace_events_from(
        &mut drain,
        &mut None,
        &mut s,
        &mut t,
        &scope(),
        &mut tracer,
        &mut output,
        &mut true,
        &mut None::<Vec<u8>>,
        None,
    )
    .unwrap();
    assert!(!s.has_process_state(old));
    assert_eq!(vector(&s), (1, 0, 1, 0, 1, 0));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    // `closed` was never set: a post-exit event reopens the task
    // instead of being refused.
    let image = ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    assert!(t.admit_history(1, 100, image, 250).0.is_some());
    assert_eq!(t.exit_counters_for_test(), (0, 0, 1, 0));
}

#[test]
fn token_gated_root_completion_still_retires_exactly_once() {
    // B1 step-6 twin: a root-completed (closed) task is excluded from
    // exit matching, so an exit plus a token-gated root completion of
    // the same key retires exactly once — sessions.closed moves once,
    // rows are freed once, and the unmatched exit drops with its gap.
    // The history path keeps the R10 entry (only the exit path frees
    // it), so no second refund exists to double-spend.
    let plan = plan();
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut state =
        semantics::State::for_capture(&plan, CapturePolicy::Allowlisted, domain.clone());
    let mut tracker = process::Tracker::for_producer(domain.clone(), 64);
    let mut positive = ev(100, 90, 0, 0);
    positive.root_affiliation = 1;
    positive.ts_ns = 100;
    feed(&mut state, &mut tracker, [positive]);
    let completed = key(90, 0);
    assert!(state.has_process_state(completed));
    // Token-gated root completion closes the task and retires it. The
    // tail reduces a rowless call, not a second open of the same handle
    // (re-observing an open supersede-closes it by existing semantics).
    let mut tail_call = ev(100, 90, 0, 2);
    tail_call.ts_ns = 150;
    let mut drain = EventDrain::over_domain(
        crate::events::root_fence_tests::source([tail_call]),
        domain.clone(),
    );
    let mut tail = crate::events::OwnedRootTail::new(
        OriginalRootExit::test_reaped(domain),
        Instant::now() + Duration::from_secs(1),
    );
    drain.begin_root_tail(&mut tail).unwrap();
    let domain_id = drain.domain_id();
    assert_eq!(
        drain
            .poll_root_tail(&mut tail, 8, |event| reduce_profile_event(
                domain_id,
                &mut tracker,
                &mut state,
                &scope(),
                event
            ))
            .unwrap(),
        crate::events::RootTailProgress::Reached
    );
    apply_original_root_retirement(&mut tracker, &mut state, tail.complete().unwrap()).unwrap();
    assert!(!state.has_process_state(completed));
    assert_eq!(state.sessions().closed, 1);
    assert_eq!(
        state.memory_lens().reduced.len,
        1,
        "the history path keeps the R10 entry"
    );
    // A later exit for the pid matches no open task: the closed task
    // is excluded, so the exit retries, then drops unmatched — and
    // sessions.closed still counts the single retirement.
    tracker.note_exit_taps(
        vec![crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 200,
        }],
        1000,
    );
    for _ in 0..2 {
        let due = tracker.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
        assert!(due.is_empty(), "closed tasks never match an exit");
    }
    assert_eq!(tracker.pending_exit_taps_for_test(), 1);
    let due = tracker.retire_exits_due(1000, 1000, EXIT_RETIRE_PER_DRAIN_BUDGET, false);
    assert!(due.is_empty());
    assert_eq!(tracker.pending_exit_taps_for_test(), 0);
    assert_eq!(tracker.exit_counters_for_test(), (0, 1, 0, 0));
    assert_eq!(state.sessions().closed, 1, "retired exactly once");
}

#[test]
fn exit_retire_budget_carries_unexamined_exits_to_the_next_drain() {
    // Budget twin: one retire call examines at most `budget` exits in
    // tap order; due-but-unexamined exits carry over to the next drain
    // instead of dropping.
    let (mut s, mut t, _) = setup(64);
    for (pid, cookie) in [(100u32, 90u64), (101, 91), (102, 92)] {
        let mut first = ev(pid, cookie, 0, 0);
        first.ts_ns = 100;
        feed(&mut s, &mut t, [first]);
    }
    t.note_exit_taps(
        (100u32..=102).map(|pid| crate::history::ExitTap {
            pid,
            hook_ts_ns: 200,
        }),
        1000,
    );
    let first = semantics::ProcessKey::history(1, 90, 0, 100);
    let second = semantics::ProcessKey::history(1, 91, 0, 101);
    let third = semantics::ProcessKey::history(1, 92, 0, 102);
    let due = t.retire_exits_due(1000, 1000, 2, false);
    assert_eq!(due, std::collections::BTreeSet::from([first, second]));
    assert_eq!(t.pending_exit_taps_for_test(), 1);
    s.retire_processes(&due);
    let due = t.retire_exits_due(1000, 1000, 2, false);
    assert_eq!(due, std::collections::BTreeSet::from([third]));
    assert_eq!(t.pending_exit_taps_for_test(), 0);
    s.retire_processes(&due);
    assert_eq!(s.sessions().closed, 3);
}

/// Collects `(json path, before, after)` for every value that differs
/// between two rendered documents.
fn json_diffs(
    before: &serde_json::Value,
    after: &serde_json::Value,
    path: String,
    out: &mut Vec<(String, serde_json::Value, serde_json::Value)>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            let mut keys = std::collections::BTreeSet::new();
            keys.extend(a.keys());
            keys.extend(b.keys());
            for key in keys {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let left = a.get(key).unwrap_or(&serde_json::Value::Null);
                let right = b.get(key).unwrap_or(&serde_json::Value::Null);
                json_diffs(left, right, child, out);
            }
        }
        (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
            for (index, (left, right)) in a.iter().zip(b.iter()).enumerate() {
                json_diffs(left, right, format!("{path}[{index}]"), out);
            }
            if a.len() != b.len() {
                out.push((path, before.clone(), after.clone()));
            }
        }
        _ => out.push((path, before.clone(), after.clone())),
    }
}
