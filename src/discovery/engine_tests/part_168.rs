/// The records that wait when the capture ends are applied in several parts.
/// All processes are listed once for the report, after the last part, and not
/// after each. That one look still finds that a process ended.
#[test]
fn the_end_of_a_capture_looks_at_all_processes_once() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let driver = system_scope_build_driver(dir.path());
    let provider = system_scope_build_fixture(dir.path(), "late");
    let mut holder = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    assert_eq!(engine.view_table.views().len(), 1);
    holder.reap().unwrap();
    u07_name_members(scope.path(), &[]);
    session.dequeues.extend(
        (0..=2 * LIVE_DISCOVERY_DRAIN_QUANTUM)
            .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed))),
    );
    session.dequeues.push_back(Ok(None));
    let (ticks, parts) = (engine.tick.serial(), session.counter_reads());
    engine.drain_discovery_terminal_from(&mut session).expect("the drain");
    assert!(session.counter_reads() - parts >= 3, "several parts");
    assert_eq!(engine.tick.serial() - ticks, 1, "one look at all processes");
    assert!(engine.view_table.views().is_empty(), "the ended process is let go");
    assert_eq!(final_look_rows(&engine), 0);
}

/// A process ends and that is the last record. At the end of a capture nothing
/// is attached or detached any more, so the cleanup after that exit waits for
/// good. All processes are looked at anyway. One that started meanwhile is named
/// if it has a provider; without one nothing was missed.
#[test]
fn an_exit_as_the_last_record_does_not_cost_the_last_look() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let driver = system_scope_build_driver(dir.path());
    let provider = system_scope_build_fixture(dir.path(), "last");
    for late in ["", "sleep", "provider"] {
        let mut holder = system_scope_spawn_loaded(&driver, &provider);
        let (mut engine, scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
        u07_tick(&mut engine, &mut ScriptedSession::default(), &mut true);
        assert_eq!(engine.view_table.views().len(), 1);
        let mut session = stopped_session_for(&engine);
        let ended = holder.pid();
        holder.reap().unwrap();
        let another = match late {
            "sleep" => Some(sleeping_process()),
            "provider" => Some(system_scope_spawn_loaded(&driver, &provider)),
            _ => None,
        };
        let members: Vec<u32> = another.iter().map(SystemScopeChildGuard::pid).collect();
        u07_name_members(scope.path(), &members);
        session.dequeues.push_back(Ok(Some(crate::events::DiscoveryItem::Record(
            exit_record_for(ended, crate::attach::monotonic_ns().unwrap()),
        ))));
        session.dequeues.push_back(Ok(None));
        let ticks = engine.tick.serial();
        engine.drain_discovery_terminal_from(&mut session).expect("the drain");
        assert!(!engine.retire.queued().is_empty(), "the cleanup waits");
        assert_eq!(engine.tick.serial() - ticks, 1, "one look at all processes");
        assert_eq!(final_look_rows(&engine), 0);
        assert!(!engine.view_table.views().iter().any(|view| view.pid() == ended));
        assert_eq!(slot_changes(&session), 0, "the look changes no hook");
        let skips = &engine.publish.counters.object_skips;
        assert_eq!(has_stop_time_newcomer_mark(&engine), late == "provider", "{late}: {skips:?}");
        let rows = skips.iter().filter(|skip| skip.subject == "live inventory transaction");
        assert_eq!(rows.count(), usize::from(late == "provider"), "{late}: {skips:?}");
    }
}

fn sleeping_process() -> SystemScopeChildGuard {
    let mut command = std::process::Command::new("sleep");
    let child = command.arg("600").die_with_parent().spawn().expect("a process without a provider");
    let child = SystemScopeChildGuard::new(child);
    wait_sleep_child_parked(child.pid());
    child
}

fn slot_changes(session: &ScriptedSession) -> usize {
    session.attached_slots.len()
        + session.detached_slots.len()
        + session.dynamic_attach_calls.len()
        + session.dynamic_loader_attach_calls
}

/// The same exit, but the records after it cannot be read. The look belongs
/// after the last record, so it is not made and the report says so.
#[test]
fn an_exit_before_a_failed_read_keeps_the_missing_look_named() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let driver = system_scope_build_driver(dir.path());
    let provider = system_scope_build_fixture(dir.path(), "cut");
    let mut holder = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
    u07_tick(&mut engine, &mut ScriptedSession::default(), &mut true);
    let mut session = stopped_session_for(&engine);
    let exit = exit_record_for(holder.pid(), crate::attach::monotonic_ns().unwrap());
    holder.reap().unwrap();
    u07_name_members(scope.path(), &[]);
    session.dequeues.push_back(Ok(Some(crate::events::DiscoveryItem::Record(exit))));
    session.dequeues.extend(
        (0..LIVE_DISCOVERY_DRAIN_QUANTUM)
            .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed))),
    );
    session.dequeues.push_back(Err(anyhow::anyhow!("ring read failed")));
    let ticks = engine.tick.serial();
    engine
        .drain_discovery_terminal_to_position(&mut session, 0, &mut false)
        .expect_err("the ring cannot be read");
    assert!(session.dequeues.is_empty(), "the exit was read");
    assert_eq!(engine.tick.serial(), ticks, "no look");
    assert_eq!(final_look_rows(&engine), 1);
}

/// Reading the rest of the records fails after the first part. The look that
/// was left to the last part never comes, and the report says so.
#[test]
fn a_missing_last_look_at_all_processes_is_named() {
    let (mut engine, _scope) = u07_engine(&[], &[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend(
        (0..LIVE_DISCOVERY_DRAIN_QUANTUM)
            .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed))),
    );
    session.dequeues.push_back(Err(anyhow::anyhow!("ring read failed")));
    let ticks = engine.tick.serial();
    engine
        .drain_discovery_terminal_to_position(&mut session, 0, &mut false)
        .expect_err("the ring cannot be read");
    assert_eq!(engine.tick.serial(), ticks, "no look");
    assert_eq!(final_look_rows(&engine), 1);
}

/// More processes started before the end than requests fit in the queue. The
/// drain looks at all processes to make room, still reads every record, and
/// sees that a process ended.
#[test]
fn many_starts_at_the_end_of_a_capture_are_all_worked_off() {
    for starts in [600_u32, 6_000] {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let provider = system_scope_build_fixture(dir.path(), "late");
        let mut holder = system_scope_spawn_loaded(&driver, &provider);
        let (mut engine, scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
        let mut session = ScriptedSession::default();
        u07_tick(&mut engine, &mut session, &mut true);
        assert_eq!(engine.view_table.views().len(), 1);
        holder.reap().unwrap();
        u07_name_members(scope.path(), &[]);
        session.dequeues.extend((0..starts).map(|index| {
            Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
                FAKE_PID_FLOOR + index,
            ))))
        }));
        session.dequeues.push_back(Ok(None));
        let ticks = engine.tick.serial();
        engine.drain_discovery_terminal_from(&mut session).expect("the drain");
        let looks = engine.tick.serial() - ticks;
        println!("{starts} starts: {looks} looks");
        assert!(session.dequeues.is_empty(), "{starts}: every record is read");
        assert_eq!(engine.terminal_capacity_backlog_for_test(), 0);
        assert!(engine.view_table.views().is_empty(), "{starts}: the ended process is let go");
        assert!(looks <= 1 + u64::from(starts) / 256, "{starts} starts: {looks} looks");
        assert_eq!(final_look_rows(&engine), 0);
    }
}

/// A pressure pass serves one process, so it is not the last look at all of
/// them, not even in the last part.
#[test]
fn a_pressure_pass_is_not_the_last_look_at_all_processes() {
    for in_service in [true, false] {
        let (mut engine, _scope) = u07_engine(&[], &[]);
        engine.tick.owe_final_look();
        engine.tick.note_final_drain(FinalDrain::LastPart);
        engine.pressure.pressure_service_active = in_service;
        u07_tick(&mut engine, &mut ScriptedSession::default(), &mut true);
        assert_eq!(engine.tick.missed_final_look(), in_service);
    }
}

/// More living processes start near the end than the drain can work off. When
/// it stops before its last look at all of them, the report says so.
#[test]
fn many_living_starts_at_the_end_of_a_capture_are_looked_at_or_named() {
    let sleeps = e06_spawn_sleeps(500);
    let pids: Vec<u32> = sleeps.iter().map(SystemScopeChildGuard::pid).collect();
    let (mut engine, scope) = u07_engine(&[], &[]);
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    u07_name_members(scope.path(), &pids);
    session.dequeues.extend(
        pids.iter().map(|pid| Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(*pid))))),
    );
    session.dequeues.push_back(Ok(None));
    engine.drain_discovery_terminal_from(&mut session).expect("the drain");
    assert!(engine.pressure.passes() > 0, "the queue was full");
    assert_eq!(final_look_rows(&engine), 1);
}

fn final_look_rows(engine: &Engine) -> usize {
    let counters = &engine.publish.counters;
    counters
        .object_skips
        .iter()
        .chain(&engine.publish.plan.skipped)
        .filter(|skip| skip.reason.contains("without its look at all processes"))
        .count()
}

/// The time asked for ends while a tick has processes left to scan. It begins
/// no further scan and says so.
#[test]
fn a_tick_past_the_end_of_the_capture_time_begins_no_scan() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let driver = system_scope_build_driver(dir.path());
    let provider = system_scope_build_fixture(dir.path(), "waiting");
    let (mut engine, scope) = u07_engine(&[], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);

    let waiting = system_scope_spawn_loaded(&driver, &provider);
    u07_name_members(scope.path(), &[waiting.pid()]);
    let looked_at = |engine: &Engine| {
        engine.view_table.views().iter().any(|view| view.pid() == waiting.pid())
    };
    engine.capture_ends_in(Some(std::time::Duration::ZERO));
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(!looked_at(&engine), "the time is over");
    let named = new_processes_deferred(NEW_PROCESSES_DEFERRED[1]);
    assert!(
        engine.publish.counters.object_skips.contains(&named)
            || engine.publish.plan.skipped.contains(&named),
        "the process left out is named"
    );
    engine.capture_ends_in(None);
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(looked_at(&engine), "only the time held it up");
}
