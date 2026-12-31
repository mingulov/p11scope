
/// View-collapse fix7 F1 at the admission seam (codex blocking): a live
/// admission whose scan wants more pins than the reserve covers stops
/// mid-scan — the view defers whole under the RESERVE tail (not the
/// fd-table-exhausted tail: nothing filled, the guard tripped first),
/// the pid owes a handles-first retry, and the retry stages once
/// capacity frees. Child at 256/256 with blockers leaving zero
/// projected pin-opens (the loop-top still admits; the first pin would
/// breach), scanning a dlopened fixture provider, so the stop fires on
/// the first pin deterministically. Runs in an isolated child.
#[test]
fn intra_scan_reserve_stop_defers_whole_view_for_retry() {
    const TEST: &str =
        "discovery::engine::tests::intra_scan_reserve_stop_defers_whole_view_for_retry";
    if !crate::test_support::isolation::enter(TEST, "intra-scan-stop") {
        return;
    }
    const SOFT: u64 = 256;
    // The fixture provider is built and loaded before the limit drops:
    // a hintless self-scan sees no provider modules, while the hinted
    // scan below deterministically yields the fixture's pins.
    let provider = E07Provider::dlopen();
    let current = crate::test_support::isolation::FdLimitGuard::current();
    assert!(
        current.rlim_max >= SOFT,
        "the box must allow a 256 hard fd limit for the intra-scan-stop child"
    );
    let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
    // Blockers hold the table to zero projected pin-opens above the
    // reserve: the loop-top still admits (127 leaves 129), the view
    // open consumes one more, and the first pin would breach — so the
    // stop fires deterministically on the first pin. Real room stays
    // ample, so only the projection can stop this scan — never a real
    // `EMFILE`.
    let target_open = SOFT - crate::fd_budget::VIEW_ADMISSION_FD_RESERVE - 1;
    let mut blockers = Vec::new();
    loop {
        let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
            .expect("a readable count while holding blockers") as u64;
        assert!(
            open <= target_open,
            "ambient fds already past the {target_open} target: {open}"
        );
        if open == target_open {
            break;
        }
        blockers
            .push(std::fs::File::open("/dev/null").expect("a blocker must open below the target"));
    }
    let live_pid = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.module_hints = vec![provider.path.clone()];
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
        "the stopped scan defers whole: {failed:?} {skipped:?}"
    );
    assert!(
        !new_views.iter().any(|(view, _, _)| view.pid() == live_pid),
        "the stopped scan stages no view"
    );
    let waited: Vec<_> = skipped
        .iter()
        .filter(|skip| skip.subject == "library file open")
        .collect();
    assert!(
        !waited.is_empty(),
        "the stop files pre-emptive waits: {skipped:?}"
    );
    assert!(
        waited.iter().all(|skip| skip
            .reason
            .contains(crate::discovery::identity::PIN_RESERVE_STOP_DETAIL)),
        "the waits name the pre-emptive reserve stop: {skipped:?}"
    );
    assert!(
        !skipped
            .iter()
            .any(|skip| skip.reason.contains("Too many open files")),
        "no EMFILE: the stop came first: {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.subject == "live discovery tick"
                && skip
                    .reason
                    .contains("capture file-descriptor reserve exhausted")),
        "the stop files the reserve tail: {skipped:?}"
    );
    assert!(
        !skipped.iter().any(|skip| skip
            .reason
            .contains("fd table exhausted while opening a library")),
        "nothing filled: no fd-table-exhausted tail: {skipped:?}"
    );
    assert!(
        engine.handles.handles_deferred.contains_key(&live_pid),
        "the deferral marks the pid for a handles-first retry"
    );
    // Next-tick preservation: after capacity frees, the same pid stages
    // on retry, the mark is spent, and the production path measured the
    // defer-to-retry delay.
    drop(blockers);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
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
        "the retry stages once capacity frees: {failed:?} {skipped:?}"
    );
    assert!(
        !skipped
            .iter()
            .any(|skip| skip.subject == "library file open"),
        "the retry waits for nothing: {skipped:?}"
    );
    assert!(
        !engine.handles.handles_deferred.contains_key(&live_pid),
        "the retry spends the handles-first mark"
    );
    assert!(
        engine.handles.handles_last_retry_delay_ns.is_some(),
        "the retry measures its defer-to-retry delay"
    );
}

/// View-collapse fix8 F2 at the admission seam (codex blocking
/// 1001-handle probe): a live admission whose scan wants more NEW pins
/// than the handle budget covers stops mid-scan — the view defers
/// whole under the BUDGET tail (not the fd-table-exhausted tail:
/// nothing over the cap was retained, the guard tripped first), the
/// pid owes a handles-first retry, and the retry stages once the
/// budget frees. No rlimit games: a scripted cap of 2 with one held
/// lender and two dlopened fixture providers trips the stop
/// deterministically on the second new pin.
#[test]
fn intra_scan_budget_stop_defers_whole_view_for_retry() {
    const TEST: &str =
        "discovery::engine::tests::intra_scan_budget_stop_defers_whole_view_for_retry";
    if !crate::test_support::isolation::enter(TEST, "e07-intra-scan-budget") {
        return;
    }
    let first = E07Provider::dlopen();
    let second = E07Provider::dlopen();
    let live_pid = std::process::id();
    let hints = vec![first.path.clone(), second.path.clone()];
    // The fixture proves itself first: the hinted self-scan must yield
    // at least two pins, or the stop below would have nothing to trip.
    {
        let view = ProcessView::open(ProcessViewId::for_test(999), live_pid).unwrap();
        let mut budget = CaptureWorkBudget::default();
        let mut timings = crate::timing::StageTimings::new();
        let (scan, _) = Engine::scan_retained_view(
            &view,
            &hints,
            &HookRegistry::builtin(),
            &mut budget,
            false,
            &mut timings,
            &mut TeardownDeferralBudget::new(),
            None,
            None,
            crate::discovery::handle_table::Filing::Untracked,
        );
        let (_, pins, _) = scan.expect("the fixture scan runs");
        assert!(
            pins.pinned().count() >= 2,
            "two providers pin at least two files: {}",
            pins.pinned().count()
        );
    }
    let mut engine = Engine::empty();
    engine.inputs.module_hints = hints;
    // One held lender (distinct from the scan's files), cap 2: the
    // loop-top admits, the first new pin fits, the second trips.
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        std::path::Path::new("/dev/null"),
        None,
        0,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    engine.view_table.scan_inputs.insert(
        ProcessViewId::for_test(1001),
        ScanInput {
            modules: Vec::new(),
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    engine.file_fixture_pins_for_test();
    engine.set_table_cap_for_test(2);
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
        "the stopped scan defers whole: {failed:?} {skipped:?}"
    );
    assert!(
        !new_views.iter().any(|(view, _, _)| view.pid() == live_pid),
        "the stopped scan stages no view"
    );
    let waited: Vec<_> = skipped
        .iter()
        .filter(|skip| skip.subject == "library file open")
        .collect();
    assert!(
        !waited.is_empty(),
        "the stop files pre-emptive waits: {skipped:?}"
    );
    assert!(
        waited.iter().all(|skip| skip
            .reason
            .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)),
        "the waits name the pre-emptive budget stop: {skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.subject == "live discovery tick"
                && skip.reason.contains("library-handle budget")),
        "the stop files the budget tail: {skipped:?}"
    );
    assert!(
        !skipped.iter().any(|skip| skip
            .reason
            .contains("fd table exhausted while opening a library")),
        "nothing over the cap was retained: no fd-table-exhausted tail: {skipped:?}"
    );
    assert!(
        engine.handles.handles_deferred.contains_key(&live_pid),
        "the deferral marks the pid for a handles-first retry"
    );
    // Next-tick preservation: after the budget frees, the same pid
    // stages on retry and the mark is spent.
    engine.set_table_cap_for_test(1000);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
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
        "the retry stages once the budget frees: {failed:?} {skipped:?}"
    );
    assert!(
        !skipped
            .iter()
            .any(|skip| skip.subject == "library file open"),
        "the retry waits for nothing: {skipped:?}"
    );
    assert!(
        !engine.handles.handles_deferred.contains_key(&live_pid),
        "the retry spends the handles-first mark"
    );
}

/// View-collapse fix7 21:10 addendum (deferred-first + measured retry):
/// a newcomer deferred for handles owes a handles-first retry — the
/// deferral marks it with its deferral clock, the release lets the
/// immediate next round stage it, and the production path measures the
/// defer-to-retry delay. The delay value is printed for the report and
/// asserted only for presence: it rides host scheduling, never a bound.
#[test]
fn library_handle_deferral_marks_handles_first_and_retries() {
    let child = spawn_execed_sleep();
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
    let live_pid = child.pid();
    let tick_start = 1_000_000u64;
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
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
        "the over-budget pid stays queued: {failed:?}"
    );
    assert!(
        !new_views.iter().any(|(view, _, _)| view.pid() == live_pid),
        "the over-budget pid stages no view"
    );
    assert!(
        engine.handles.handles_deferred.contains_key(&live_pid),
        "the deferral marks the pid for a handles-first retry"
    );
    assert!(
        engine.handles.handles_last_retry_delay_ns.is_none(),
        "no retry yet: no delay measured"
    );
    // Release: drop one held input (2 held, cap 2 → 1 held, under cap).
    engine.view_table.scan_inputs.remove(&ProcessViewId::for_test(1001));
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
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
        "the next round stages the retry: {failed:?} {skipped:?}"
    );
    assert!(
        !engine.handles.handles_deferred.contains_key(&live_pid),
        "the retry spends the handles-first mark"
    );
    let delay = engine
        .handles.handles_last_retry_delay_ns
        .expect("the retry measures its defer-to-retry delay");
    eprintln!("handles_retry_delay_ns={delay}");
    drop(child);
}

/// View-collapse fix7 21:10 addendum (deferred-first ordering): a
/// handles-deferred pid attempts FIRST in the next round, ahead of
/// window order (stable otherwise — the scheduler's fairness order
/// stands within each part).
#[test]
fn handles_deferred_pid_attempted_first_in_window() {
    // The handle drops immediately (no zombie to wait): the `sleep 600`
    // child outlives this sub-second admission either way.
    let _other_guard = spawn_execed_sleep();
    let other = _other_guard.pid();
    let live = std::process::id();
    let mut engine = Engine::empty();
    engine
        .handles.handles_deferred
        .insert(live, crate::attach::monotonic_ns());
    let tick_start = 1_000_000u64;
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
    let max_scan_pids = engine.turnover.max_scan_pids;
    // Window order names the other pid first; the retry must still win.
    let (new_views, failed, skipped) = engine.admit_inventory_new_views(
        vec![other, live],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut tick_now,
    );
    let staged: Vec<u32> = new_views.iter().map(|(view, _, _)| view.pid()).collect();
    assert_eq!(
        staged,
        vec![live, other],
        "the handles-deferred pid stages first: {staged:?} {failed:?} {skipped:?}"
    );
    assert!(
        !engine.handles.handles_deferred.contains_key(&live),
        "the retry spends the handles-first mark"
    );
    assert!(
        engine.handles.handles_last_retry_delay_ns.is_some(),
        "the retry measures its defer-to-retry delay"
    );
}

/// View-collapse fix7 21:10 addendum (immediate round on release): a
/// tick that frees handles while a handles-deferred retry still pends
/// owes the next round immediately — through the frame flag the run
/// loop takes. No owed round when nothing pends, or when nothing freed
/// (a pending retry without a release waits for the next frame, never
/// a futile immediate spin).
#[test]
fn tick_handle_release_owes_an_immediate_round() {
    // Pending + a freed library handle → the round is owed, and the
    // take clears the flag.
    let mut engine = Engine::empty();
    engine.handles.handles_deferred.insert(FAKE_PID, Some(7));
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
    // The release the note observes is a tabled release: file the
    // fixtures first (two distinct /dev/null opens, two rows), then
    // free one.
    engine.file_fixture_pins_for_test();
    engine.view_table.scan_inputs.remove(&ProcessViewId::for_test(1001));
    engine.note_tick_handle_release(2, 0);
    assert!(
        engine.handles.handles_freed_frame_owed,
        "a freed handle with a pending retry owes the next round"
    );
    assert!(engine.take_handles_freed_frame());
    assert!(
        !engine.take_handles_freed_frame(),
        "the take clears the owed round"
    );
    // Pending + a freed view (its pidfd, no pins) → owed as well.
    let mut engine = Engine::empty();
    engine.handles.handles_deferred.insert(FAKE_PID, Some(7));
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    engine.view_table.views.push(view);
    assert!(engine.view_table.views.pop().is_some(), "the view held, then freed");
    engine.note_tick_handle_release(0, 1);
    assert!(
        engine.handles.handles_freed_frame_owed,
        "a freed view with a pending retry owes the next round"
    );
    // Nothing pending → never owed, even across a release.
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
    engine.view_table.scan_inputs.remove(&ProcessViewId::for_test(1001));
    engine.note_tick_handle_release(2, 0);
    assert!(
        !engine.handles.handles_freed_frame_owed,
        "no pending retry: a release owes no round"
    );
    // Pending but nothing freed → no owed round (no futile spin).
    let mut engine = Engine::empty();
    engine.handles.handles_deferred.insert(FAKE_PID, Some(7));
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        std::path::Path::new("/dev/null"),
        None,
        0,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    engine.view_table.scan_inputs.insert(
        ProcessViewId::for_test(1001),
        ScanInput {
            modules: Vec::new(),
            pins,
            counters: DiscoveryCounters::default(),
        },
    );
    engine.file_fixture_pins_for_test();
    engine.note_tick_handle_release(1, 0);
    assert!(
        !engine.handles.handles_freed_frame_owed,
        "no release: the pending retry waits for the next frame"
    );
}

/// View-collapse fix7 21:10 addendum, tick wiring: a live tick that
/// retires a view (handles freed) while a handles-deferred pid still
/// pends owes the immediate next round through the frame flag.
#[test]
fn tick_with_release_and_pending_handles_owes_frame() {
    let _live_guard = spawn_execed_sleep();
    let live = _live_guard.pid();
    let dead = spawn_execed_sleep();
    let dead_pid = dead.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(live);
    engine.view_table.ids.set_next(1);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), dead_pid).unwrap());
    dead.close();

    engine.request_refresh(live, None);
    engine
        .handles.handles_deferred
        .insert(live, crate::attach::monotonic_ns());
    // The live pid never attempts this tick: held back past any retry
    // pass, so the retry still pends when the release lands.
    engine.newcomer.held_back.insert(
        live,
        HeldBack {
            strikes: 1,
            retry_pass: u64::MAX,
            start_time: None,
        },
    );
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::default();
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    // The retirement may settle over a tick or two; every tick re-arms
    // nothing, so the owed flag on the settling tick is this tick's own
    // release observation.
    for _ in 0..5 {
        engine
            .refresh_inventory(
                &mut session,
                &mut true,
                &mut Vec::new(),
                &mut PendingViewRetirements::new(),
                &mut *collect,
                &mut PauseClosure::new(true),
                &mut tick_now,
            )
            .expect("the tick runs");
        if engine.view_table.views.is_empty() {
            break;
        }
    }
    assert!(
        engine.view_table.views.is_empty(),
        "the stale view retired, freeing its handles"
    );
    assert!(
        engine.handles.handles_deferred.contains_key(&live),
        "the unattempted retry still pends"
    );
    assert!(
        engine.take_handles_freed_frame(),
        "the release with a pending retry owes the immediate round"
    );
}
/// C3: discovery-before-semantics ordering. The discovery batch publishes
/// synchronously before it returns: when the arrival batch (refresh commit
/// plus tail) completes, the published artifact already carries the
/// arrival, so an event drain reducing into semantics next cannot observe
/// pre-arrival facts. Pinned on the owned lifecycle with the publication
/// revisions as sequence numbers: the pre-batch observation sits at the
/// pre-arrival revision, and the batch advances and re-syncs the published
/// revision exactly once. A scripted event drain after the batch then
/// reduces CALLs through the real reducer at the published revision, with
/// nothing unpublished left to observe.
#[test]
fn discovery_batch_publishes_synchronously_before_it_returns() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_before_load();
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.publish_batch_tail(false).unwrap();
    let pre_plan = engine.publish.plan.clone();
    let published_before = engine.publish.published_facts_revision;
    // Observation 1 (pre-arrival): corroboration is unobservable.
    assert_eq!(engine.publish.discovery.uncorroborated, 1);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    assert!(!engine.publish.discovery.modules[0].corroborated);
    let pre_arrival = engine.publish.discovery.clone();

    // The arrival batch: refresh commits and publishes, the tail
    // re-syncs. No step defers publication past the batch return.
    fixture.load();
    refresh_until_provider_mapped(&mut engine, fixture.child.pid());
    engine.publish_batch_tail(false).unwrap();

    // Synchronous: the batch return already carries the arrival.
    assert_eq!(engine.publish.discovery.uncorroborated, 0);
    assert!(engine.publish.discovery.modules[0].corroborated);
    assert_ne!(engine.publish.discovery, pre_arrival);
    // Sequenced: the arrival advanced the published revision, and the
    // tail left no unpublished mutation behind.
    assert!(engine.publish.published_facts_revision > published_before);
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);

    // Observation 2 (post-publication): a scripted event drain reduces
    // CALLs through the real reducer after the batch. Sequence: arrival
    // (facts R1) → publication (published R1) → observation (the drain
    // sees the published plan at R1, with nothing unpublished left for
    // the reducer to trip over).
    let arrival = engine.publish.facts_revision;
    assert_eq!(engine.publish.published_facts_revision, arrival);
    let child_pid = fixture.child.pid();
    let call = || p11scope_ebpf_common::Event {
        event_type: p11scope_ebpf_common::event_type::CALL,
        pid_tgid: u64::from(child_pid) << 32,
        session: 7,
        slot_id: 0,
        slot: 0,
        capture: p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ..p11scope_ebpf_common::Event::default()
    };
    let process = semantics::ProcessKey::from_pid(child_pid);
    let drain_script = |state: &mut semantics::State| {
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::events([call(), call()], usize::MAX),
            1,
        );
        let may_remain = drain.poll(None, |ev| {
            state.observe_process(process, &ev);
            std::ops::ControlFlow::Continue(())
        });
        assert!(!may_remain, "the scripted drain consumes its whole script");
        assert_eq!(drain.malformed(), 0, "the script decodes cleanly");
    };
    // The reducer's pre-arrival observation at R0: the same script through
    // the pre-arrival plan. This fixture's stub provider table carries no
    // semantic descriptors (both plans slot-identical, zero semantics), so
    // no session opens either side — the order proof is sequential, and
    // these counts fail loudly if the fixture ever gains descriptors.
    let mut pre_state = semantics::State::new(&pre_plan);
    drain_script(&mut pre_state);
    assert_eq!(pre_state.sessions().opened, 0);
    assert_eq!(
        pre_state
            .cgroups()
            .values()
            .map(|cgroup| cgroup.calls)
            .sum::<u64>(),
        2,
        "the pre-arrival reducer observes its script"
    );
    // The reducer's post-arrival observation at R1: the published plan.
    let mut post_state = semantics::State::new(&engine.publish.plan);
    drain_script(&mut post_state);
    assert_eq!(post_state.sessions().opened, 0);
    assert_eq!(
        post_state
            .cgroups()
            .values()
            .map(|cgroup| cgroup.calls)
            .sum::<u64>(),
        2,
        "the reducer observes post-arrival facts"
    );
    // ... and at observation time nothing was unpublished: no reducer can
    // observe a fact this batch did not publish.
    assert_eq!(engine.publish.published_facts_revision, arrival);
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);
}

/// D1: cold/warm coverage-equality harness (unprivileged-runnable). Two
/// back-to-back engines run the same discover → refresh → quiet-tail
/// procedure over the same loaded owned child: the first run is cold
/// (page cache, mount-table caches), the second warm. Both must agree on
/// the catalog (discovery modules), the attach set (plan slots), and the
/// per-stage call counts (invocation counts, not wall time — only wall
/// time may differ). Any mismatch prints `BENCH_DISCOVERY_INVALID` and
/// fails: the bench script excludes such samples from the statistics,
/// counts them, and fails the run at the end. Each run also prints one
/// `BENCH_DISCOVERY <json>` sample line for the script.
#[test]
fn cold_and_warm_discovery_agree_on_catalog_attach_sets_and_call_counts() {
    use crate::timing::StageKind;

    fn discover_loaded(fixture: &DiscoveryLifecycleFixture) -> Engine {
        let pid = fixture.child.pid();
        let mut args = system_args(vec![fixture.provider.clone()], None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        args.manifests = vec![fixture.manifest.clone()];
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the owned generation");
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("discover loaded child")
    }

    fn bench_line(tag: &str, wall_ms: u64, engine: &Engine) {
        let stages = engine.stage_timings();
        let ms: Vec<String> = StageKind::ALL
            .iter()
            .map(|stage| {
                format!(
                    "\"{}\":{}",
                    stage.as_str(),
                    stages.total_ns(*stage) / 1_000_000
                )
            })
            .collect();
        let calls: Vec<String> = StageKind::ALL
            .iter()
            .map(|stage| format!("\"{}\":{}", stage.as_str(), stages.invocations(*stage)))
            .collect();
        let newcomer = engine.newcomer_stats(crate::attach::monotonic_ns());
        let (publishes, skips) = engine.tail_stats();
        println!(
            "BENCH_DISCOVERY {{\"run\":\"{tag}\",\"wall_ms\":{wall_ms},\
             \"modules\":{},\"slots\":{},\"stage_ms\":{{{}}},\
             \"stage_invocations\":{{{}}},\"tail_publishes\":{publishes},\
             \"tail_skips\":{skips},\"newcomer_admitted\":{},\
             \"newcomer_admitted_unknown\":{},\"newcomer_pending\":{}}}",
            engine.publish.discovery.modules.len(),
            engine.publish.plan.slots.len(),
            ms.join(","),
            calls.join(","),
            newcomer.admitted,
            newcomer.admitted_unknown,
            newcomer.pending,
        );
    }

    let mut fixture = DiscoveryLifecycleFixture::start();
    // Load first: both engines see identical target state.
    fixture.load();
    let pid = fixture.child.pid();

    let mut snapshots = Vec::new();
    for tag in ["cold", "warm"] {
        let wall_start = std::time::Instant::now();
        let mut engine = discover_loaded(&fixture);
        engine.scheduler.set_quantum_ns_for_test(u64::MAX);
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        engine.publish_batch_tail(false).unwrap();
        // One refresh cycle exercises the newcomer arrival → admission
        // path; the trailing quiet tail exercises the B1 skip.
        engine.request_refresh(pid, crate::attach::monotonic_ns());
        refresh_inventory_once(&mut engine);
        engine.publish_batch_tail(false).unwrap();
        engine.publish_batch_tail(false).unwrap();
        let wall_ms = wall_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        bench_line(tag, wall_ms, &engine);
        let calls: Vec<u64> = StageKind::ALL
            .iter()
            .map(|stage| engine.stage_timings().invocations(*stage))
            .collect();
        snapshots.push((
            engine.publish.discovery.modules.clone(),
            engine.publish.plan.slots.clone(),
            calls,
            engine.tail_stats(),
        ));
    }

    let (cold_modules, cold_slots, cold_calls, cold_tail) = &snapshots[0];
    let (warm_modules, warm_slots, warm_calls, warm_tail) = &snapshots[1];
    let mut mismatches: Vec<String> = Vec::new();
    if cold_modules != warm_modules {
        mismatches.push("catalog objects differ".to_string());
    }
    if cold_slots != warm_slots {
        mismatches.push("attach sets differ".to_string());
    }
    if cold_calls != warm_calls {
        mismatches.push(format!(
            "call counts differ: {cold_calls:?} vs {warm_calls:?}"
        ));
    }
    if cold_tail != warm_tail {
        mismatches.push(format!(
            "tail counters differ: {cold_tail:?} vs {warm_tail:?}"
        ));
    }
    if !mismatches.is_empty() {
        println!("BENCH_DISCOVERY_INVALID {}", mismatches.join("; "));
        panic!("cold/warm coverage mismatch: {}", mismatches.join("; "));
    }
}

/// A3: the newcomer queue-age path end to end at the engine seam. A
/// diff-discovered arrival marked at T admits at T+5ms and samples a
/// known 5ms age; a refresh-first arrival keeps the earlier mark across
/// orders; a clock-unknown arrival counts unknown, never zero; a pid
/// waiting in both queues counts pending once.
#[test]
fn newcomer_arrival_to_admission_samples_queue_ages() {
    let mut engine = Engine::empty();
    // Diff-first order: arrival mark, then admission 5ms later.
    engine.mark_newcomer_arrival(FAKE_PID, Some(1_000_000_000));
    // Refresh-first order: the queued refresh predates the diff mark.
    engine.request_refresh(FAKE_PID_2, Some(2_000_000_000));
    engine.mark_newcomer_arrival(FAKE_PID_2, Some(2_010_000_000));
    // Clock-unknown: no mark at all (arrival clock unreadable).
    engine.mark_newcomer_arrival(FAKE_PID_3, None);
    // Still waiting: marked, never admitted.
    engine.mark_newcomer_arrival(FAKE_PID_4, Some(3_000_000_000));
    engine.request_refresh(FAKE_PID_4, Some(3_000_000_000));

    let waiting = engine.newcomer_stats(Some(3_010_000_000));
    assert_eq!(waiting.admitted, 0);
    // FAKE_PID, FAKE_PID_2, FAKE_PID_3, FAKE_PID_4 — the double-queued pid counts once.
    assert_eq!(waiting.pending, 4);
    assert_eq!(waiting.oldest_pending_age_ms, Some(2010));

    engine.sample_newcomer_admission(FAKE_PID, Some(1_005_000_000));
    engine.unseen.read(FAKE_PID, 1_005_000_000, None);
    engine.sample_newcomer_admission(FAKE_PID_2, Some(2_004_000_000));
    engine.unseen.read(FAKE_PID_2, 2_004_000_000, None);
    engine.sample_newcomer_admission(FAKE_PID_3, Some(2_004_000_000));
    engine.unseen.read(FAKE_PID_3, 2_004_000_000, None);
    let stats = engine.newcomer_stats(Some(3_010_000_000));
    assert_eq!(stats.admitted, 2);
    assert_eq!(stats.admitted_unknown, 1);
    assert_eq!(stats.max_admitted_age_ms, Some(5));
    assert_eq!(stats.mean_admitted_age_ms(), Some(4));
    // FAKE_PID_4 (both queues, counted once) plus FAKE_PID_2's refresh request, which
    // the admission sampler does not consume — the refresh pass owns that
    // queue and drains it when the refresh is serviced.
    assert_eq!(stats.pending, 2);
    assert_eq!(stats.dropped, 0);

    // Past the queue cap the excess consumed request of a gone member is
    // dropped with its loss and a dropped age (here clock-unknown: the
    // diff never marked it), run-path R2; a reachable member defers.
    let queued = engine.refresh_queue.len();
    // Hermetic fill: the fill range and the overflow newcomer must be
    // impossible pids (no /proc entry on any host), so the excess request
    // is dropped the same way on every host.
    let fill_base = FAKE_PID_FLOOR;
    let overflow_pid = FAKE_PID_FLOOR + 10_000;
    assert!(
        fill_base >= FAKE_PID_FLOOR && overflow_pid >= FAKE_PID_FLOOR,
        "the overflow fill and newcomer must sit above every real pid"
    );
    for pid in 0..(MAX_PENDING_REFRESH - queued) as u32 {
        engine.request_refresh(fill_base + pid, Some(4_000_000_000));
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let truncated_before = engine.intake.discovery_truncated;
    engine.request_refresh_consumed(overflow_pid, Some(4_001_000_000));
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert_eq!(
        engine.intake.discovery_truncated,
        truncated_before + 1,
        "a dropped consumed request counts its loss"
    );
    let stats = engine.newcomer_stats(Some(4_002_000_000));
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.dropped_unknown, 1);
}
