
/// A batch tail with no unpublished input reuses byte-identical facts.
/// Proved by counter (publishes vs skips), not timing; the published
/// `discovery` JSON, the attach plan, the pin revision, and the retained
/// generation are identical across the skip.
#[test]
fn batch_tail_skip_republishes_byte_identical_facts() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_before_load();
    // The refreshes below must be idle after the first one: an unbounded
    // tick quantum keeps a loaded host from deferring the first rescan
    // to a later "idle" refresh (which then corroborates and changes the
    // facts).
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let generation = engine.view_table.views[0].id();
    fixture.load();
    engine.request_refresh(fixture.child.pid(), None);
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();

    // The explicit successful publication already completed this revision.
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(engine.tail_stats(), (0, 1));
    let facts = serde_json::to_value(&engine.publish.discovery).unwrap();
    let plan = engine.publish.plan.clone();
    let pinned_revision = engine.publish.pinned.revision();

    // A quiet tail skips the recompute — observable only in the counter.
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(engine.tail_stats(), (0, 2));
    assert_eq!(serde_json::to_value(&engine.publish.discovery).unwrap(), facts);
    assert_eq!(engine.publish.plan, plan);
    assert_eq!(engine.publish.pinned.revision(), pinned_revision);
    assert_eq!(engine.view_table.views[0].id(), generation);

    // A dirtied input republishes: absorbed scan time alone (no `changed`)
    // forces the tail to run, so the skip can never hide a mutation.
    engine.absorb_scan_counters(DiscoveryCounters::default());
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(engine.tail_stats(), (1, 2));

    // Consumer resynchronization still sees the change, while the completed
    // publication needs no additional merge or projection.
    let published = publication_operation_counts(&engine);
    engine.publish_batch_tail(true).unwrap();
    assert_eq!(engine.tail_stats(), (1, 3));
    assert_eq!(publication_operation_counts(&engine), published);

    // The same skip fires on real idle batches, not just direct tail
    // calls: each refresh finds nothing to do and its tail skips, leaving
    // the published discovery JSON byte-identical.
    let facts = serde_json::to_value(&engine.publish.discovery).unwrap();
    for skips in [4u64, 5] {
        refresh_inventory_once(&mut engine);
        engine.publish_batch_tail(false).unwrap();
        assert_eq!(engine.tail_stats(), (1, skips));
        assert_eq!(serde_json::to_value(&engine.publish.discovery).unwrap(), facts);
    }

    // A clean publish still runs after the skips: newly absorbed scan
    // time forces the tail to run again.
    engine.absorb_scan_counters(DiscoveryCounters::default());
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(engine.tail_stats(), (2, 5));
}

/// C2: the tick deep-scan quantum is honored on the refreshed-rescan path.
/// A zero quantum expires before the first scan (any clock poll is past a
/// zero deadline, deterministically — no wall-clock dependence): the view
/// defers with explicit evidence and its refresh request is retained for
/// the next tick, never dropped. The newcomer-admission loop's own gate
/// has its injected mid-path test below.
#[test]
fn expired_tick_quantum_defers_refreshed_scans_with_requests_retained() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_before_load();
    fixture.load();
    let pid = fixture.child.pid();
    engine.request_refresh(pid, None);
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    refresh_inventory_once(&mut engine);
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the deferred refresh request stays queued"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skipped| skipped.reason.contains("tick deep-scan quantum exhausted")),
        "the deferral publishes explicit evidence: {:?}",
        engine.publish.counters.object_skips
    );
}

/// C2: the tick deep-scan quantum is honored mid-path on the
/// newcomer-admission loop. An injected clock passes the first two checks
/// and expires before the third scan: exactly one scan runs (the live
/// pid's; the dead pid's open fails first), and the last pid defers with
/// its request retained and explicit evidence. No wall clock is read on
/// this path: the script drives every quantum poll, and an exhausted
/// script reads a failed clock, which also stops the phase.
#[test]
fn tick_quantum_expires_mid_path_in_newcomer_admission() {
    let mut engine = Engine::empty();
    let live_pid = std::process::id();
    // Pids that can never be alive: the open fails deterministically, so
    // only the quantum decides whether they are attempted or deferred.
    let dead_pid = u32::MAX - 1;
    let deferred_pid = u32::MAX;
    let tick_start = 1_000_000u64;
    let quantum = 500u64;
    engine.scheduler.set_tick_quantum_ns_for_test(quantum);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let script = [
        Some(tick_start),
        Some(tick_start),
        Some(tick_start + quantum + 1),
    ];
    let mut script = script.into_iter();
    let mut tick_now = || script.next().flatten();
    let max_scan_pids = engine.turnover.max_scan_pids;
    let (new_views, failed, skipped) = engine.admit_inventory_new_views(
        vec![live_pid, dead_pid, deferred_pid],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut tick_now,
    );
    // Mid-path, not pre-first: exactly one scan ran — the live pid's. The
    // dead pid's open failed before any scan, and the deferred pid's scan
    // never started.
    assert_eq!(engine.turnover.deep_scans, 1);
    // ... and the loop stopped before the end: the last pid deferred with
    // its request retained and explicit evidence, unstaged like the dead
    // one, while the live pid was attempted exactly once.
    assert!(
        failed.contains(&dead_pid),
        "open failure stays queued: {failed:?}"
    );
    assert!(
        failed.contains(&deferred_pid),
        "the deferred pid stays queued: {failed:?}"
    );
    assert!(
        !new_views
            .iter()
            .any(|(view, _, _)| view.pid() == dead_pid || view.pid() == deferred_pid),
        "neither the dead nor the deferred pid stages a view"
    );
    let staged_live = new_views.iter().any(|(view, _, _)| view.pid() == live_pid);
    // Staged and queued at once is only the second look that a program
    // without a library gets.
    let second_look = engine
        .refresh_queue
        .get(&live_pid)
        .is_some_and(|request| request.asked_by == AskedBy::Look);
    assert!(
        staged_live != failed.contains(&live_pid) || (staged_live && second_look),
        "the live pid stages xor stays queued, or gets a second look"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("remaining new processes deferred")),
        "the deferral publishes explicit evidence: {skipped:?}"
    );
}

/// N3 wiring twin: with the coordinator's reserver set, pre-existing
/// retained views and newly admitted views carry the mount-table
/// parking grant; without it their reads stay one-shot.
#[test]
fn admitted_inventory_views_carry_the_mount_park_grant() {
    for granted in [false, true] {
        let mut engine = Engine::empty();
        let sleep = e06_spawn_sleeps(1);
        let old =
            crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(501), sleep[0].pid())
                .unwrap();
        engine.view_table.views.push(old);
        if granted {
            let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
            engine.set_mount_park_reserver(pool.reserver());
        }
        assert!(
            engine
                .view_table.views
                .iter()
                .all(|view| view.mount_table_parking_granted() == granted),
            "granted={granted}: pre-existing views carry the grant iff set"
        );
        let live_pid = std::process::id();
        engine
            .scheduler
            .set_tick_quantum_ns_for_test(3_600_000_000_000);
        engine.scheduler.begin_deep_scan_tick(Some(1_000_000));
        let mut tick_now = || Some(1_000_000u64);
        let max_scan_pids = engine.turnover.max_scan_pids;
        let (new_views, failed, _) = engine.admit_inventory_new_views(
            vec![live_pid],
            &AdmissionLedger::Free {
                backlog: BTreeSet::new(),
            },
            max_scan_pids,
            &mut tick_now,
        );
        assert!(
            failed.contains(&live_pid),
            "granted={granted}: the staged pid owes one prompt re-verify: {failed:?}"
        );
        let staged: Vec<_> = new_views
            .iter()
            .filter(|(view, _, _)| view.pid() == live_pid)
            .collect();
        assert_eq!(
            staged.len(),
            1,
            "granted={granted}: the live pid stages exactly once"
        );
        assert_eq!(
            staged[0].0.mount_table_parking_granted(),
            granted,
            "the staged view carries the grant iff the reserver is set"
        );
    }
}

/// N3 wiring twin (negative): a bare engine reports no park reserver.
#[test]
fn bare_engine_reports_no_mount_park_reserver() {
    assert!(!Engine::empty().mount_park_reserver_for_test());
}

/// Park-debit drive twin (scan_and_pin_with_proof): a granted scan
/// that parks mid-table holds its park at scan end, and the funnel
/// debits exactly one fd. A minimal sleep keeps the mapping count low,
/// and the leg adapts to the measured table and mapping count so the
/// table cannot complete within the scan; ungranted and roomy controls
/// debit nothing.
#[test]
fn scan_and_pin_with_proof_debits_a_newly_parked_mount_table() {
    let sleep = e06_spawn_sleeps(1);
    let table_len = std::fs::read_to_string("/proc/self/mountinfo")
        .expect("a readable table")
        .len() as u64;
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", sleep[0].pid()))
        .expect("readable maps")
        .lines()
        .count() as u64;
    assert!(
        table_len > 8 * (maps + 2),
        "premise: the table dwarfs the mappings ({table_len} bytes, {maps} maps)"
    );
    let leg = table_len / (4 * maps + 8);
    for (granted, legged) in [(false, true), (true, true), (true, false)] {
        let view = ProcessView::open(ProcessViewId::for_test(503), sleep[0].pid()).unwrap();
        if granted {
            let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
            view.grant_mount_table_parking(pool.reserver());
        }
        let mut budget = if legged {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: leg,
                total_bytes: u64::MAX,
            })
        } else {
            CaptureWorkBudget::default()
        };
        let mut counters = DiscoveryCounters::default();
        let mut stage = crate::timing::StageTimings::new();
        let mut tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let scanned = scan_and_pin_with_proof(
            &view,
            &[],
            &HookRegistry::builtin(),
            &mut budget,
            &mut counters,
            false,
            &mut stage,
            &mut TeardownDeferralBudget::new(),
            None,
            |request, view, budget| {
                crate::discovery::scan::scan_process_view_examined(request, view, budget)
                    .map(|(outcome, examined, _, own_shape)| (outcome, examined, own_shape))
            },
            Some(&mut tick),
            crate::discovery::handle_table::Filing::Untracked,
        );
        assert!(
            scanned.is_ok(),
            "granted={granted} legged={legged}: leg parks become skips, never scan errors"
        );
        let expect = u64::from(granted && legged);
        assert_eq!(
            tick.opened(),
            expect,
            "granted={granted} legged={legged}: the scan debits exactly its new park"
        );
        assert_eq!(
            view.has_parked_mount_table(),
            granted && legged,
            "granted={granted} legged={legged}: the slot holds exactly the granted parked read"
        );
    }
}

/// Park-debit drive twin (scan_retained_view): same funnel contract
/// through the retained path — a granted scan that parks mid-table
/// holds its park at scan end and debits exactly one fd. A minimal
/// sleep keeps the mapping count low, and the leg adapts to the
/// measured table and mapping count so the table cannot complete
/// within the scan; ungranted and roomy controls debit nothing.
#[test]
fn scan_retained_view_debits_a_newly_parked_mount_table() {
    let sleep = e06_spawn_sleeps(1);
    let table_len = std::fs::read_to_string("/proc/self/mountinfo")
        .expect("a readable table")
        .len() as u64;
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", sleep[0].pid()))
        .expect("readable maps")
        .lines()
        .count() as u64;
    assert!(
        table_len > 8 * (maps + 2),
        "premise: the table dwarfs the mappings ({table_len} bytes, {maps} maps)"
    );
    let leg = table_len / (4 * maps + 8);
    for (granted, legged) in [(false, true), (true, true), (true, false)] {
        let view = ProcessView::open(ProcessViewId::for_test(504), sleep[0].pid()).unwrap();
        if granted {
            let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
            view.grant_mount_table_parking(pool.reserver());
        }
        let mut budget = if legged {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: leg,
                total_bytes: u64::MAX,
            })
        } else {
            CaptureWorkBudget::default()
        };
        let mut stage = crate::timing::StageTimings::new();
        let mut tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (scanned, _) = Engine::scan_retained_view(
            &view,
            &[],
            &HookRegistry::builtin(),
            &mut budget,
            false,
            &mut stage,
            &mut TeardownDeferralBudget::new(),
            None,
            Some(&mut tick),
            crate::discovery::handle_table::Filing::Untracked,
        );
        assert!(
            scanned.is_ok(),
            "granted={granted} legged={legged}: leg parks become skips, never scan errors"
        );
        let expect = u64::from(granted && legged);
        assert_eq!(
            tick.opened(),
            expect,
            "granted={granted} legged={legged}: the scan debits exactly its new park"
        );
        assert_eq!(
            view.has_parked_mount_table(),
            granted && legged,
            "granted={granted} legged={legged}: the slot holds exactly the granted parked read"
        );
    }
}

/// View-collapse fix6 A2 (owner 20:20): past the concurrent library-handle
/// cap the newcomer-admission loop defers with its requests retained and a
/// counted named gap, never dropping. The test cap of 2 exercises the same
/// gate the thousand does; two pre-held `/dev/null` handles trip it before
/// the live pid is attempted.
#[test]
fn library_handle_budget_defers_newcomer_past_cap() {
    let mut engine = Engine::empty();
    for id in [1001u32, 1002] {
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            std::path::Path::new("/dev/null"),
            None,
            0,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        engine.view_table.scan_inputs.insert(
            ProcessViewId::for_test(id),
            ScanInput {
                modules: Vec::new(),
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
    }
    engine.file_fixture_pins_for_test();
    engine.set_table_cap_for_test(2);
    let live_pid = std::process::id();
    let tick_start = 1_000_000u64;
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
    let max_scan_pids = engine.turnover.max_scan_pids;
    let (new_views, failed, skipped) = engine.admit_inventory_new_views(
        vec![live_pid],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut tick_now,
    );
    assert!(
        failed.contains(&live_pid),
        "the over-budget pid stays queued: {failed:?}"
    );
    assert!(
        !new_views.iter().any(|(view, _, _)| view.pid() == live_pid),
        "the over-budget pid stages no view"
    );
    assert!(
        skipped.iter().any(|skip| skip.subject == "library handles"
            && skip.reason.contains("library-handle budget")
            && skip.reason.contains("deferred to the next tick")),
        "the deferral files the counted named gap: {skipped:?}"
    );
}

/// Healthy control for the budget twin above: under the cap the same
/// newcomer stages. Passes before the gate exists (nothing defers) and
/// after (two held handles are below the thousand).
#[test]
fn library_handle_headroom_admits_newcomer() {
    let mut engine = Engine::empty();
    for id in [1001u32, 1002] {
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            std::path::Path::new("/dev/null"),
            None,
            0,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        engine.view_table.scan_inputs.insert(
            ProcessViewId::for_test(id),
            ScanInput {
                modules: Vec::new(),
                pins,
                counters: DiscoveryCounters::default(),
            },
        );
    }
    let live_pid = std::process::id();
    let tick_start = 1_000_000u64;
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
    let max_scan_pids = engine.turnover.max_scan_pids;
    let (new_views, failed, skipped) = engine.admit_inventory_new_views(
        vec![live_pid],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut tick_now,
    );
    assert!(
        new_views.iter().any(|(view, _, _)| view.pid() == live_pid),
        "the under-budget pid stages: {failed:?} {skipped:?}"
    );
    assert!(
        !skipped.iter().any(|skip| skip.subject == "library handles"),
        "no budget gap under the cap: {skipped:?}"
    );
}

/// The wait-deferral matcher (fix6 A3): only the pin-open wait subject
/// defers a view; ordinary per-path skips never do.
#[test]
fn scan_wait_matcher_fires_only_on_the_wait_subject() {
    let waited = Skipped {
        subject: "library file open".into(),
        reason: "x".into(),
    };
    let ordinary = Skipped {
        subject: "/lib/x.so".into(),
        reason: "y".into(),
    };
    assert!(scan_pins_waited(&[ordinary.clone(), waited]));
    assert!(!scan_pins_waited(&[ordinary]));
    assert!(!scan_pins_waited(&[]));
}

/// The pre-emptive-stop matcher (fix7 F1): only a scan whose waits are
/// ALL reserve stops (nothing attempted — the guard tripped first)
/// files the reserve tail; any real open-exhaustion wait keeps the
/// fd-table-exhausted tail.
#[test]
fn scan_pins_waited_only_for_reserve_names_the_preemptive_stop() {
    let stop = Skipped {
        subject: "library file open".into(),
        reason: format!(
            "/lib/a.so: {}; the pin waits for the next tick",
            crate::discovery::identity::PIN_RESERVE_STOP_DETAIL
        ),
    };
    let exhausted = Skipped {
        subject: "library file open".into(),
        reason: "/lib/b.so: opening object within retained target root: Too many open files (os error 24); the pin waits for the next tick".into(),
    };
    let ordinary = Skipped {
        subject: "/lib/c.so".into(),
        reason: "identity_mismatch: the mapping changed under the scan".into(),
    };
    assert!(scan_pins_waited_only_for_reserve(&[
        ordinary.clone(),
        stop.clone()
    ]));
    assert!(!scan_pins_waited_only_for_reserve(&[
        stop.clone(),
        exhausted.clone()
    ]));
    assert!(!scan_pins_waited_only_for_reserve(&[exhausted]));
    assert!(!scan_pins_waited_only_for_reserve(&[ordinary]));
    assert!(!scan_pins_waited_only_for_reserve(&[]));
}

/// View-collapse fix8 F2 (budget tail): the matcher fires only when
/// every wait gap carries the not-attempted budget detail — a real
/// open-exhaustion wait beside it keeps the fd-table-exhausted tail,
/// and ordinary per-path skips never matter.
#[test]
fn scan_pins_waited_only_for_budget_names_the_preemptive_stop() {
    let stop = Skipped {
        subject: "library file open".into(),
        reason: format!(
            "/lib/a.so: {}; the pin waits for the next tick",
            crate::discovery::identity::PIN_BUDGET_STOP_DETAIL
        ),
    };
    let reserve = Skipped {
        subject: "library file open".into(),
        reason: format!(
            "/lib/b.so: {}; the pin waits for the next tick",
            crate::discovery::identity::PIN_RESERVE_STOP_DETAIL
        ),
    };
    let exhausted = Skipped {
        subject: "library file open".into(),
        reason: "/lib/c.so: opening object within retained target root: Too many open files (os error 24); the pin waits for the next tick".into(),
    };
    let ordinary = Skipped {
        subject: "/lib/d.so".into(),
        reason: "identity_mismatch: the mapping changed under the scan".into(),
    };
    assert!(scan_pins_waited_only_for_budget(&[
        ordinary.clone(),
        stop.clone()
    ]));
    assert!(!scan_pins_waited_only_for_budget(&[
        stop.clone(),
        exhausted.clone()
    ]));
    assert!(!scan_pins_waited_only_for_budget(&[
        stop.clone(),
        reserve.clone()
    ]));
    assert!(!scan_pins_waited_only_for_budget(&[exhausted]));
    assert!(!scan_pins_waited_only_for_budget(&[reserve]));
    assert!(!scan_pins_waited_only_for_budget(&[ordinary]));
    assert!(!scan_pins_waited_only_for_budget(&[]));
}

/// N1 (controller 17:27, I3 scope): the defer-whole tail names the
/// typed wait cause behind the scan's waits, never the
/// fd-exhaustion text — except a real handle-exhaustion wait, which
/// keeps the fd tail, and the unanimous pre-emptive stops, which
/// keep their tails.
#[test]
fn defer_whole_tail_names_the_typed_wait_cause() {
    use crate::discovery::identity::WaitCause::*;
    // Unanimous pre-emptive stops keep their tails.
    assert_eq!(
        defer_whole_tail(&[ReserveStop, ReserveStop]),
        DeferWholeTail::Reserve
    );
    assert_eq!(defer_whole_tail(&[BudgetStop]), DeferWholeTail::Budget);
    // Any handle-exhaustion wait keeps the fd tail, as do mixed
    // pre-emptive stops with no other cause (the legacy text).
    assert_eq!(
        defer_whole_tail(&[HandleExhaustion]),
        DeferWholeTail::Handles
    );
    assert_eq!(
        defer_whole_tail(&[IoCeiling, HandleExhaustion]),
        DeferWholeTail::Handles
    );
    assert_eq!(
        defer_whole_tail(&[ReserveStop, BudgetStop]),
        DeferWholeTail::Handles
    );
    assert_eq!(defer_whole_tail(&[]), DeferWholeTail::Handles);
    // Every capture-budget cause names itself.
    for cause in [
        IoCeiling,
        WorkCeiling,
        Deadline,
        ClockUnavailable,
        TableWindowCeiling,
        InterfaceWindowCeiling,
    ] {
        assert_eq!(
            defer_whole_tail(&[cause]),
            DeferWholeTail::Cause(cause),
            "{cause:?} names its own tail"
        );
    }
    // Mixed capture-budget waits name the first cause in scan order
    // (pre-emptive stops break the loop, so they sort last).
    assert_eq!(
        defer_whole_tail(&[Deadline, IoCeiling]),
        DeferWholeTail::Cause(Deadline)
    );
    assert_eq!(
        defer_whole_tail(&[IoCeiling, ReserveStop]),
        DeferWholeTail::Cause(IoCeiling)
    );
    assert_eq!(
        defer_whole_tail(&[ParkRefused]),
        DeferWholeTail::Cause(ParkRefused),
        "a refused park names its own tail, never the handles text"
    );
    assert_eq!(
        defer_whole_tail(&[WorkCeiling, BudgetStop]),
        DeferWholeTail::Cause(WorkCeiling)
    );
}

/// N1: a scan cut short by a capture-budget wait still owes the pass
/// cursor its CutShortBudgetStop member outcome; handle-class waits,
/// scans that never got a working turn, and empty waits record
/// nothing.
#[test]
fn waited_member_outcome_keeps_the_budget_stop_record() {
    use crate::discovery::identity::WaitCause::*;
    use crate::discovery::scan_pass::MemberOutcome;
    for cause in [
        IoCeiling,
        WorkCeiling,
        Deadline,
        ClockUnavailable,
        TableWindowCeiling,
        InterfaceWindowCeiling,
    ] {
        assert_eq!(
            waited_member_outcome(None, &[cause]),
            Some(MemberOutcome::CutShortBudgetStop),
            "{cause:?} cuts the scan short"
        );
        assert_eq!(
            waited_member_outcome(Some("already stopped"), &[cause]),
            None,
            "{cause:?} under an already-stopped budget never got a turn"
        );
    }
    for cause in [HandleExhaustion, ReserveStop, BudgetStop, ParkRefused] {
        assert_eq!(
            waited_member_outcome(None, &[cause]),
            None,
            "{cause:?} records nothing"
        );
    }
    assert_eq!(
        waited_member_outcome(None, &[HandleExhaustion, IoCeiling]),
        Some(MemberOutcome::CutShortBudgetStop),
        "one budget stop among handle waits still cuts short"
    );
    assert_eq!(waited_member_outcome(None, &[]), None);
}

/// N1: the scan funnel channels the typed pin-wait causes beside the
/// gaps, in scan order — the defer-whole tail reads these, never the
/// gap text.
#[test]
fn scan_channels_typed_pin_wait_causes() {
    use crate::discovery::identity::WaitCause;
    let pid = std::process::id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let hooks = HookRegistry::builtin();
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 56_317_450,
    };
    let mut module = crate::discovery::identity::test_fixture::module(key);
    module.path = "/bin/sh".into();
    module.tables = Vec::new();
    module.view = view.id();
    module.mount_namespace = view.mount_namespace();
    // Healable exhaustion: the work allowance is spent before the
    // first pin, so the pin waits instead of proving.
    let mut budget = CaptureWorkBudget::with_work_ceiling(1);
    assert!(budget.charge(1));
    let mut counters = DiscoveryCounters::default();
    scan_and_pin_with(
        &view,
        &[],
        &hooks,
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_: &ScanRequest<'_>, _: &ProcessView, _: &mut CaptureWorkBudget| {
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: vec![module],
                skipped: vec![],
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .unwrap();
    assert_eq!(counters.pin_wait_causes, vec![WaitCause::WorkCeiling]);
    assert!(
        scan_pins_waited(&counters.object_skips),
        "the wait still files its gap: {:?}",
        counters.object_skips
    );
}

/// N1: every wait cause owns its defer-whole head text, including
/// the handle-class defensive mapping.
#[test]
fn defer_whole_cause_head_names_each_cause() {
    use crate::discovery::identity::WaitCause::*;
    for (cause, head) in [
        (
            IoCeiling,
            "capture attempted-I/O ceiling reached while reading a library",
        ),
        (
            WorkCeiling,
            "capture discovery work ceiling reached while scanning a library",
        ),
        (
            Deadline,
            "capture discovery deadline reached while scanning a library",
        ),
        (
            ClockUnavailable,
            "monotonic clock read failed while scanning a library",
        ),
        (
            TableWindowCeiling,
            "discovery window table decode allowance reached while scanning a library",
        ),
        (
            InterfaceWindowCeiling,
            "discovery window interface decode allowance reached while scanning a library",
        ),
        (
            HandleExhaustion,
            "fd table exhausted while opening a library",
        ),
        (ReserveStop, "capture file-descriptor reserve exhausted"),
        (BudgetStop, "capture library-handle budget exhausted"),
        (
            ParkRefused,
            "capture resource pool refused the mount-table park",
        ),
    ] {
        assert_eq!(defer_whole_cause_head(cause), head, "{cause:?}");
    }
}
