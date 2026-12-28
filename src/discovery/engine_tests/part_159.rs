
/// Runs one refresh as its own pass, with a new scan allowance.
fn tick_as_a_new_pass(engine: &mut Engine, session: &mut ScriptedSession) {
    assert!(
        engine.budget.pass_owner().end_pass().is_none(),
        "the deferral row reports the stop of the pass"
    );
    u07_tick(engine, session, &mut true);
}

fn has_scan_deferral_row(engine: &Engine) -> bool {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .chain(&engine.publish.plan.skipped)
        .any(|skip| {
            skip.subject == "live discovery tick"
                || crate::discovery::scan::names_pass_allowance(&skip.reason)
        })
}

/// Six busy processes and a scan allowance that covers about two of them per
/// pass: every process is examined after some passes and nothing is reported
/// missing. While one still waits, the row stands.
#[test]
fn processes_past_one_scan_allowance_are_examined_in_later_passes() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "past-allowance");
    let driver = system_scope_build_driver(dir.path());
    let busy: Vec<_> = (0..6)
        .map(|_| system_scope_spawn_loaded(&driver, &provider))
        .collect();
    let pids: Vec<u32> = busy.iter().map(|process| process.pid()).collect();

    // What one process costs, from an engine without a limit in reach.
    let (mut alone, _scope) = u07_engine(&pids[..1], std::slice::from_ref(&provider));
    u07_tick(&mut alone, &mut ScriptedSession::default(), &mut true);
    let one = alone.budget.consumption_snapshot().work_units;
    assert!(one > 0);

    let (mut engine, _scope) = u07_engine(&pids, std::slice::from_ref(&provider));
    engine.budget.set_work_ceiling_for_test(one * 5 / 2);
    let mut session = ScriptedSession::default();
    tick_as_a_new_pass(&mut engine, &mut session);
    let first = engine.view_table.views.len();
    assert!((1..6).contains(&first), "one allowance covered {first} of 6");
    engine.withdraw_completed_quantum_deferrals();
    assert!(has_scan_deferral_row(&engine), "processes still wait");

    let mut passes = 1;
    while engine.view_table.views.len() < 6 || !engine.refresh_queue.is_empty() {
        passes += 1;
        assert!(passes < 40, "{} of 6 examined", engine.view_table.views.len());
        tick_as_a_new_pass(&mut engine, &mut session);
    }
    for view in &engine.view_table.views {
        assert!(
            engine
                .publish
                .modules
                .iter()
                .any(|module| module.scanned.view == view.id()),
            "the provider of {} was found",
            view.pid()
        );
    }
    engine.withdraw_completed_quantum_deferrals();
    assert!(
        !has_scan_deferral_row(&engine),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// One process that no allowance covers is taken as far as its scan came, and
/// the row stands: it is not examined whole.
#[test]
fn a_process_larger_than_every_allowance_stays_a_gap() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "over-allowance");
    let driver = system_scope_build_driver(dir.path());
    let large = system_scope_spawn_loaded(&driver, &provider);
    let (mut alone, _scope) = u07_engine(&[large.pid()], std::slice::from_ref(&provider));
    u07_tick(&mut alone, &mut ScriptedSession::default(), &mut true);
    let one = alone.budget.consumption_snapshot().work_units;

    let (mut engine, _scope) = u07_engine(&[large.pid()], std::slice::from_ref(&provider));
    engine.budget.set_work_ceiling_for_test(one / 2);
    let mut session = ScriptedSession::default();
    let mut passes = 0;
    while engine.view_table.views.is_empty() {
        passes += 1;
        assert!(passes < 40, "the process is never given up");
        tick_as_a_new_pass(&mut engine, &mut session);
    }
    engine.withdraw_completed_quantum_deferrals();
    assert!(
        engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| crate::discovery::scan::names_pass_allowance(&skip.reason)),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// On a slow machine the first scans and the retirements of a tick outlast its
/// scan time. The refreshed views are then scanned a second time, and that
/// scan completes them: with the used-up deadline none would ever finish.
#[test]
fn a_refresh_completes_in_a_tick_whose_scans_left_used_its_time() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "slow-tick");
    let driver = system_scope_build_driver(dir.path());
    let busy = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _scope) = u07_engine(&[busy.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(engine.request_refresh(busy.pid(), None));

    engine.scheduler.set_tick_quantum_ns_for_test(100);
    // The start of the tick and the first scan are in time, all else is late.
    let mut polls = 0;
    let mut tick_now = || {
        polls += 1;
        Some(if polls <= 2 { 1_000 } else { 1_000_000 })
    };
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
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
        .expect("a refresh tick");
    assert!(engine.refresh_queue.is_empty(), "the refresh is done");
    assert!(
        !has_scan_deferral_row(&engine),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// A process that could not be read is tried again in every tick. Its row
/// stands while it waits, and once the capture ends with it unread. Other
/// processes that still wait do not keep it.
#[test]
fn an_unreadable_process_is_a_gap_only_while_it_is_unread() {
    let row = Skipped {
        subject: UNREADABLE_MEMBER_SUBJECT.into(),
        reason: UNREADABLE_MEMBER_REASON.into(),
    };
    let ends_with_row = |engine: &mut Engine| {
        engine.unseen.waiting.insert(43, Some(1));
        engine.withdraw_completed_quantum_deferrals();
        engine.publish.counters.object_skips.contains(&row)
    };
    for (counted, stands) in [
        (None, true),
        (Some(crate::discovery::unseen::CountedBy::CaptureEnd), true),
        (Some(crate::discovery::unseen::CountedBy::End), false),
        (Some(crate::discovery::unseen::CountedBy::Gone), false),
    ] {
        let mut engine = Engine::empty();
        engine.unseen.waiting.insert(41, Some(1));
        engine
            .unseen.counted
            .extend(counted.map(|counted| (41, counted)));
        assert_eq!(engine.unread_newcomer(41, true, "gone"), None);
        let filed = engine.unread_newcomer(41, false, "failed").unwrap();
        engine.note_object_skips(vec![filed]);
        assert_eq!(ends_with_row(&mut engine), stands);
    }

    let child = SettledChild::spawn();
    let view = ProcessViewId::for_test(0);
    let unread = |child: &SettledChild| {
        let mut engine = Engine::empty();
        engine
            .view_table
            .views
            .push(ProcessView::open(view, child.id()).unwrap());
        let filed = engine.unread_view(0, "failed").unwrap();
        engine.note_object_skips(vec![filed]);
        engine
    };
    assert!(ends_with_row(&mut unread(&child)), "alive and never read");
    let mut read = unread(&child);
    read.note_view_read(view);
    assert!(!ends_with_row(&mut read), "a later scan read it");
    let mut ended = unread(&child);
    drop(child);
    assert!(!ends_with_row(&mut ended), "it ended");
}
