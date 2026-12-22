
/// F4 forwarding twin, wired: the declared-layer match counts its
/// stats and comparisons through the shared stride cursor and aborts
/// on the wired stop — nothing folds, the row waits in the carry —
/// and the next pass folds it exactly once. The signal travels from
/// a visit hook through the production stop query (no injected
/// predicate), and the twin counts the matcher's visits at the
/// coordinator call site to prove the trip lands inside the match.
#[test]
fn fold_forwarding_match_aborts_on_stop_and_resumes_exact() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let id = stage_exited_caller(&mut native, 5020, 100);
    native
        .scene
        .coordinator
        .binder
        .stage_cookie_for_test(domain, 100, 0, Some(id));
    for module in 0..10u64 {
        native
            .scene
            .coordinator
            .registry_mut()
            .scripted_module_edge(
                ModuleKey::physical(8, 1, 7000 + module, None, "/fold/forward.so"),
                id,
            );
    }
    native
        .scene
        .coordinator
        .set_forwarding(vec![std::path::PathBuf::from("no-such-layer.so"); 100]);
    native.scene.coordinator.note_rendered_callers(&[id]);
    // One declaration and comparison visit per row plus one
    // ordered-output visit per module (bare names stat nothing):
    // 100 declarations over the scripted modules plus the fixture
    // module.
    let modules = native.scene.coordinator.registry().modules().count();
    let total = 100 + 100 * modules + modules;
    let wired = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    native
        .scene
        .coordinator
        .set_stop_source(std::sync::Arc::clone(&wired));
    // Trip the wired counter from the visit hook past planning and
    // into the match: the next stride lap aborts inside the matcher.
    let before = native.scene.coordinator.forwarding_match_visits_for_test();
    let _guard = scopekit_credit::test_hook::hold({
        let wired = std::sync::Arc::clone(&wired);
        move |units| {
            if units > 30 {
                wired.store(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0,
        "a stop inside the forwarding match folds nothing"
    );
    let visits = native.scene.coordinator.forwarding_match_visits_for_test() - before;
    assert!(
        visits > 0 && visits < total as u64,
        "the wired trip lands inside the declared-layer match after {visits} of {total} visits"
    );
    assert!(
        native.scene.coordinator.adapter.record(id).is_some(),
        "no row folds on the aborted pass"
    );
    assert_eq!(
        native.scene.coordinator.fold.rendered_callers.len(),
        1,
        "the row waits out the stop in the carry"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test(),
        vec![id],
        "the waiting row keeps its cookie binding"
    );
    drop(_guard);
    wired.store(0, std::sync::atomic::Ordering::SeqCst);
    let before = native.scene.coordinator.forwarding_match_visits_for_test();
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the next pass folds the waiting row"
    );
    assert_eq!(
        native.scene.coordinator.forwarding_match_visits_for_test() - before,
        total as u64,
        "the quiet match visits every declaration, comparison and ordered row"
    );
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "the resumed fold clears the cookie exactly once"
    );
}

/// Forwarding twin (bare names, minimal table): 100 basename
/// declarations over only the fixture module still cost one
/// planning unit each through the coordinator call site — counted
/// there, not just in the standalone matcher (which pins the truly
/// empty table) — and a wired stop inside them aborts the pass
/// with the row waiting.
#[test]
fn fold_forwarding_match_bare_names_over_fixture_module_count_and_abort() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let id = stage_exited_caller(&mut native, 5021, 100);
    native
        .scene
        .coordinator
        .binder
        .stage_cookie_for_test(domain, 100, 0, Some(id));
    native
        .scene
        .coordinator
        .set_forwarding(vec![std::path::PathBuf::from("no-such-layer.so"); 100]);
    native.scene.coordinator.note_rendered_callers(&[id]);
    // Only the fixture module stands: 100 declarations, one
    // comparison each against it, one ordered visit.
    assert_eq!(
        native.scene.coordinator.registry().modules().count(),
        1,
        "only the fixture module competes with the bare-name declarations"
    );
    let wired = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    native
        .scene
        .coordinator
        .set_stop_source(std::sync::Arc::clone(&wired));
    let before = native.scene.coordinator.forwarding_match_visits_for_test();
    let _guard = scopekit_credit::test_hook::hold({
        let wired = std::sync::Arc::clone(&wired);
        move |units| {
            if units > 10 {
                wired.store(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0,
        "a stop inside the bare-name declarations folds nothing"
    );
    let visits = native.scene.coordinator.forwarding_match_visits_for_test() - before;
    assert!(
        visits > 0 && visits < 201,
        "the wired trip lands inside the bare-name declarations after {visits} of 201 visits"
    );
    assert!(
        native.scene.coordinator.adapter.record(id).is_some(),
        "no row folds on the aborted pass"
    );
    drop(_guard);
    wired.store(0, std::sync::atomic::Ordering::SeqCst);
    let before = native.scene.coordinator.forwarding_match_visits_for_test();
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the next pass folds the waiting row"
    );
    assert_eq!(
        native.scene.coordinator.forwarding_match_visits_for_test() - before,
        201,
        "each bare-name declaration costs its unit plus its comparison"
    );
}

/// F4 charge twin: one caller with 200 cookie sequences plus a
/// bound pair and a stalled recovery costs 4 credits, and it sorts
/// last behind 1,023 single-credit siblings. A single remaining
/// credit must not admit its 4 credits of work: it waits with its
/// evidence intact and folds next pass, with every count exact.
#[test]
fn fold_costly_last_caller_waits_for_a_fresh_credit_window() {
    const SEQUENCES: u64 = 200;
    const SIBLINGS: u32 = 1023;
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..SIBLINGS {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            10_000 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    // The high-fanout caller stages last, so it sorts last: 200
    // sequences + 1 target + 1 recovery = 202 units = 4 credits
    // against the single credit the siblings leave.
    let heavy = stage_exited_caller(&mut native, 5030 + SIBLINGS, 100);
    for sequence in 0..SEQUENCES {
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + sequence,
            sequence,
            Some(heavy),
        );
    }
    let target = PairKey::scripted(domain, 500, 0, 0);
    native.scene.coordinator.pairs.pair_targets.insert(
        target,
        PairTarget::scripted_bound(
            heavy,
            ModuleKey::physical(8, 1, 7000, None, "/fold/pair.so"),
            0,
            10,
            10,
        ),
    );
    let stalled = PairKey::scripted(domain, 1500, 0, 0);
    native
        .scene
        .coordinator
        .recovery.recoveries
        .insert(stalled, PairRecovery::scripted(heavy, 0, ModuleId(3)));
    native.scene.coordinator.recovery.recovery_order.push(target);
    native.scene.coordinator.recovery.recovery_order.push(stalled);
    ids.push(heavy);
    assert_eq!(
        ids.iter().max(),
        Some(&heavy),
        "the costly caller sorts last, past its affordable window"
    );
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        u64::from(SIBLINGS),
        "one remaining credit does not admit 4 credits of work"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the costly caller waits past the credit boundary"
    );
    // The accessor reports one owner per bound sequence: all 200
    // of the waiter's sequences stay bound, and every sibling's
    // cleared (no other id appears).
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test(),
        vec![heavy; SEQUENCES as usize],
        "the waiting row keeps its cookie bindings"
    );
    assert_eq!(
        native.scene.coordinator.fold.rendered_callers.len(),
        1,
        "exactly one row waits past the cap"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the remainder resumes without a re-note"
    );
    for id in &ids {
        assert!(
            native.scene.coordinator.adapter.record(*id).is_none(),
            "every row eventually folds"
        );
    }
    // Publication safety: the heavy pair's staged base lands in
    // the dropped-pair machinery exactly once, and no late row
    // names a folded caller.
    let dropped_base: u64 = native
        .scene
        .coordinator
        .pairs.pair_targets
        .values()
        .map(|target| match target {
            PairTarget::Dropped { base, .. } => *base,
            PairTarget::Bound { .. }
            | PairTarget::Pending { .. }
            | PairTarget::Suspended { .. } => 0,
        })
        .sum();
    assert_eq!(dropped_base, 10, "the staged base lands exactly once");
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "no cookie names a folded caller"
    );
    assert!(
        native.scene.coordinator.recovery.recoveries.is_empty(),
        "no stalled recovery survives its caller"
    );
}

/// F4 close twin: four folded callers each release one last-owner
/// pidfd pin. A stop during the close drain closes only what ran
/// before it — the rest stays queued under coordinator custody —
/// while the fold receipt still publishes exactly once; the
/// resume closes the remainder, never twice.
#[test]
fn fold_close_drain_defers_queued_pins_on_stop_and_resumes_exact() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    let mut pins = Vec::new();
    for caller in 0..4u32 {
        let id = stage_exited_caller(&mut native, 5020 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        let pin = std::sync::Arc::new(crate::process::PidPin::test_proc_only(1234 + caller));
        pins.push(std::sync::Arc::downgrade(&pin));
        native
            .scene
            .coordinator
            .semantic_bindings
            .insert_for_test(semantics::SemanticCallerBinding::scripted(
                id,
                ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
                domain,
                ImageIdentity {
                    task_cookie: 500 + u64::from(caller),
                    exec_id: 1,
                },
                pin,
            ))
            .expect("the binding fits");
        ids.push(id);
    }
    for (at, pin) in pins.iter().enumerate() {
        assert_eq!(
            pin.strong_count(),
            1,
            "pin {at} is last-owned before the fold"
        );
    }
    native.scene.coordinator.note_rendered_callers(&ids);
    // Quiet through the entry gate, the four row gates and the
    // four handoff checks, tripped inside the close drain: the
    // scene stays far below one stride, so no stride check fires
    // first.
    let checks = std::cell::Cell::new(0u64);
    let stop = || {
        checks.set(checks.get() + 1);
        checks.get() > 10
    };
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers_with_stop(300, None, &stop)
            .retired,
        4,
        "the folds publish before the close drain trips"
    );
    let closed = pins.iter().filter(|pin| pin.upgrade().is_none()).count();
    assert_eq!(closed, 1, "the drain closes one pin, then defers on stop");
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        0,
        "the resume publishes no row twice"
    );
    assert!(
        pins.iter().all(|pin| pin.upgrade().is_none()),
        "the resume closes the remainder exactly once"
    );
}

/// True while `fd` names an open file description. Reads only the
/// descriptor table (`F_GETFD`); a closed number fails instead of
/// touching whatever later reuse may hold it.
fn pidfd_alive(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: `fcntl` with `F_GETFD` takes no pointer argument and
    // only queries the descriptor table entry for `fd`.
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

/// Fold four exited callers whose semantic bindings hold real
/// last-owner pidfds, stop the close drain after one close, and
/// latch the operator signal: three queued pins with live FDs wait
/// out the stop, modelling the operator-stop teardown. Returns the
/// scene with its fold receipt published, weak pins, their raw FDs
/// and the still-latched signal counter.
fn stage_latched_close_scene() -> (
    NativeScene,
    Vec<std::sync::Weak<crate::process::PidPin>>,
    Vec<std::os::fd::RawFd>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let here = std::process::id();
    let mut ids = Vec::new();
    let mut pins = Vec::new();
    let mut fds = Vec::new();
    for caller in 0..4u32 {
        let id = stage_exited_caller(&mut native, 5020 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        let pin = std::sync::Arc::new(crate::process::PidPin::test_pidfd_only(here));
        let fd = pin
            .pidfd_raw_for_test()
            .expect("pidfd_open holds a real FD");
        assert!(
            pidfd_alive(fd),
            "pin {caller} holds a live FD before the fold"
        );
        pins.push(std::sync::Arc::downgrade(&pin));
        fds.push(fd);
        native
            .scene
            .coordinator
            .semantic_bindings
            .insert_for_test(semantics::SemanticCallerBinding::scripted(
                id,
                ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
                domain,
                ImageIdentity {
                    task_cookie: 500 + u64::from(caller),
                    exec_id: 1,
                },
                pin,
            ))
            .expect("the binding fits");
        ids.push(id);
    }
    for (at, pin) in pins.iter().enumerate() {
        assert_eq!(
            pin.strong_count(),
            1,
            "pin {at} is last-owned before the fold"
        );
    }
    // The wired operator counter stays quiet through the fold; the
    // counting trip below stops the close drain after one close.
    let signals = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    native
        .scene
        .coordinator
        .set_stop_source(std::sync::Arc::clone(&signals));
    native.scene.coordinator.note_rendered_callers(&ids);
    // Quiet through the entry gate, the four row gates and the four
    // handoff checks, tripped inside the close drain: the scene
    // stays far below one stride, so no stride check fires first.
    let checks = std::cell::Cell::new(0u64);
    let latched = std::sync::Arc::clone(&signals);
    let stop = || {
        checks.set(checks.get() + 1);
        latched.load(std::sync::atomic::Ordering::SeqCst) > 0 || checks.get() > 10
    };
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers_with_stop(300, None, &stop)
            .retired,
        4,
        "the folds publish before the close drain trips"
    );
    let closed = pins.iter().filter(|pin| pin.upgrade().is_none()).count();
    assert_eq!(closed, 1, "the drain closes one pin, then defers on stop");
    // The operator signal lands during the drain and stays latched:
    // production's counter only increments, never clears.
    signals.store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(
        fds.iter()
            .zip(pins.iter())
            .filter(|(_, pin)| pin.upgrade().is_some())
            .all(|(fd, _)| pidfd_alive(*fd)),
        "every queued pin still holds a live FD under the latch"
    );
    (native, pins, fds, signals)
}

/// Terminal-close twin: with the operator signal latched, the
/// terminal drain closes every queued last-owner pidfd under a
/// quiet further-stop query — the coordinator's drop then closes
/// nothing, and the fold receipt still publishes exactly once.
#[test]
fn fold_terminal_close_drain_closes_queued_pins_with_real_fds_under_latched_stop() {
    let (mut native, pins, _fds, signals) = stage_latched_close_scene();
    assert_eq!(
        signals.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the latch stays set through teardown"
    );
    let retired = native.scene.coordinator.retired_caller_rows_for_test();
    assert_eq!(retired, 4, "the folds published before the teardown");
    let rest = native
        .scene
        .coordinator
        .drain_pending_closes_for_exit(&|| false);
    assert!(
        rest.is_empty(),
        "a quiet terminal drain closes the whole queue"
    );
    assert!(
        pins.iter().all(|pin| pin.upgrade().is_none()),
        "every queued pin closes exactly once in the terminal drain"
    );
    assert_eq!(
        signals.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the latch stays set through teardown"
    );
    assert_eq!(
        native.scene.coordinator.retired_caller_rows_for_test(),
        retired,
        "the drain publishes no row twice"
    );
    drop(native);
    assert!(
        pins.iter().all(|pin| pin.upgrade().is_none()),
        "the drop closes nothing twice"
    );
}

/// Terminal-retention twin: a set further-stop closes nothing and
/// moves the whole remainder to the exit owner outside the
/// coordinator, with its pidfds open; a mid-drain trip closes a
/// bounded prefix and retains the rest. The coordinator's drop
/// closes nothing either way, and the retention release closes
/// each remainder pin exactly once.
#[test]
fn fold_terminal_close_second_signal_retains_remainder_outside_the_drop() {
    // A set further-stop retains the whole remainder.
    let (mut native, pins, fds, signals) = stage_latched_close_scene();
    let retained = native
        .scene
        .coordinator
        .drain_pending_closes_for_exit(&|| true);
    assert_eq!(
        retained.len(),
        3,
        "a further stop retains the whole remainder"
    );
    let queued: Vec<(_, _)> = pins
        .iter()
        .zip(fds.iter())
        .filter(|(pin, _)| pin.upgrade().is_some())
        .collect();
    assert_eq!(
        queued.len(),
        3,
        "a retained remainder survives the coordinator drop"
    );
    assert!(
        queued.iter().all(|(_, fd)| pidfd_alive(**fd)),
        "retained pidfds stay open past the drop"
    );
    drop(native);
    assert_eq!(
        pins.iter().filter(|pin| pin.upgrade().is_some()).count(),
        3,
        "the drop closes nothing the exit owner holds"
    );
    drop(retained);
    assert!(
        pins.iter().all(|pin| pin.upgrade().is_none()),
        "the retention release closes each pin exactly once"
    );
    assert_eq!(
        signals.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the latch stays set through teardown"
    );
    // A trip after two closes retains just the tail.
    let (mut native, pins, _fds, _) = stage_latched_close_scene();
    let steps = std::cell::Cell::new(0u64);
    let retained = native.scene.coordinator.drain_pending_closes_for_exit(&|| {
        steps.set(steps.get() + 1);
        steps.get() > 2
    });
    assert_eq!(retained.len(), 1, "the trip keeps the undrained tail");
    assert_eq!(
        steps.get(),
        3,
        "one further-stop check runs per close plus the trip"
    );
    drop(native);
    assert_eq!(
        pins.iter().filter(|pin| pin.upgrade().is_some()).count(),
        1,
        "the drop closes nothing the exit owner holds"
    );
    drop(retained);
    assert!(
        pins.iter().all(|pin| pin.upgrade().is_none()),
        "the retention release closes the tail exactly once"
    );
}

/// D5: queue `backlog` clones of one real pidfd pin (one fd, so the
/// count, not the fd table, measures the closes) behind `callers`
/// exited callers that each hold their own last-owner pin, wire a
/// quiet operator counter, and render the callers.
fn stage_close_backlog(
    callers: u32,
    backlog: usize,
) -> (
    NativeScene,
    std::sync::Arc<crate::process::PidPin>,
    Vec<std::sync::Weak<crate::process::PidPin>>,
) {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let here = std::process::id();
    let shared = std::sync::Arc::new(crate::process::PidPin::test_pidfd_only(here));
    for _ in 0..backlog {
        native
            .scene
            .coordinator
            .fold.pending_close_queue
            .push(std::sync::Arc::clone(&shared));
    }
    let mut ids = Vec::new();
    let mut owned = Vec::new();
    for caller in 0..callers {
        let id = stage_exited_caller(&mut native, 5120 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            200 + u64::from(caller),
            0,
            Some(id),
        );
        let pin = std::sync::Arc::new(crate::process::PidPin::test_pidfd_only(here));
        owned.push(std::sync::Arc::downgrade(&pin));
        native
            .scene
            .coordinator
            .semantic_bindings
            .insert_for_test(semantics::SemanticCallerBinding::scripted(
                id,
                ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
                domain,
                ImageIdentity {
                    task_cookie: 600 + u64::from(caller),
                    exec_id: 1,
                },
                pin,
            ))
            .expect("the binding fits");
        ids.push(id);
    }
    native.scene.coordinator.note_rendered_callers(&ids);
    (native, shared, owned)
}

/// The typed close-drain state after one retire call: rows
/// retired, pins still queued, backlog clones still queued (the
/// shared pin's other owners), and the callers' own pins closed.
#[derive(Debug, PartialEq, Eq)]
struct CloseDrain {
    retired: u64,
    queued: usize,
    backlog_queued: usize,
    owned_closed: usize,
}

fn close_drain_state(
    native: &NativeScene,
    retired: u64,
    shared: &std::sync::Arc<crate::process::PidPin>,
    owned: &[std::sync::Weak<crate::process::PidPin>],
) -> CloseDrain {
    CloseDrain {
        retired,
        queued: native.scene.coordinator.fold.pending_close_queue.len(),
        backlog_queued: std::sync::Arc::strong_count(shared) - 1,
        owned_closed: owned.iter().filter(|pin| pin.upgrade().is_none()).count(),
    }
}

/// D5: a quiet pass with nothing to fold closes one credit of the
/// backlog (one stride), never the whole queue; the rest closes
/// over the following passes. A stop closes nothing.
#[test]
fn close_drain_closes_one_stride_per_quiet_pass() {
    let stride = FOLD_PLAN_STRIDE as usize;
    let (mut native, shared, owned) = stage_close_backlog(0, 200);
    let receipt = native
        .scene
        .coordinator
        .retire_rendered_callers_with_stop(300, None, &|| true);
    assert_eq!(
        close_drain_state(&native, receipt.retired, &shared, &owned),
        CloseDrain {
            retired: 0,
            queued: 200,
            backlog_queued: 200,
            owned_closed: 0,
        },
        "a stop closes nothing"
    );
    let mut left = 200;
    for pass in 0..4 {
        let receipt =
            native
                .scene
                .coordinator
                .retire_rendered_callers_with_stop(300, None, &|| false);
        left -= stride.min(left);
        assert_eq!(
            close_drain_state(&native, receipt.retired, &shared, &owned),
            CloseDrain {
                retired: 0,
                queued: left,
                backlog_queued: left,
                owned_closed: 0,
            },
            "pass {pass} closes one stride"
        );
    }
    assert_eq!(left, 0, "the backlog drains over four passes");
}

/// D5: a pass that folds callers pays the drain with its spent
/// credits: four single-credit folds close four strides, the
/// folds' own pins first, and the rest of the backlog waits.
#[test]
fn close_drain_spends_one_stride_per_fold_credit() {
    let stride = FOLD_PLAN_STRIDE as usize;
    let backlog = 300;
    let (mut native, shared, owned) = stage_close_backlog(4, backlog);
    let receipt = native
        .scene
        .coordinator
        .retire_rendered_callers_with_stop(300, None, &|| false);
    let closed = 4 * stride;
    assert_eq!(
        close_drain_state(&native, receipt.retired, &shared, &owned),
        CloseDrain {
            retired: 4,
            queued: backlog + 4 - closed,
            backlog_queued: backlog + 4 - closed,
            owned_closed: 4,
        },
        "four credits close four strides"
    );
}
