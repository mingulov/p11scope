/// The engine of a `run` whose command is process 1.
fn holding_engine(engine: &mut Engine) {
    engine.open_unseen_book();
    engine.note_members_held(1);
}

/// The end of a program that nobody read, now.
fn an_unread_program_ends(engine: &mut Engine, pid: u32) {
    let now = crate::attach::monotonic_ns().unwrap();
    engine.unseen.ended(pid, now, true, BTreeSet::new);
}

/// A program that went on with its hooks set is not named when it ends, and
/// neither is a second start of it, which nothing stops.
#[test]
fn member_stop_with_all_hooks_leaves_nothing_unread() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let StoppedMapper { pid, mut io, mut engine, .. } = stopped_mapper(&fixture);
    holding_engine(&mut engine);
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    assert!(engine.unseen.is_held(pid) || !engine.unseen.is_known(pid));
    an_unread_program_ends(&mut engine, pid);
    an_unread_program_ends(&mut engine, 4_100_000_000);
    assert_eq!(engine.pid_descendant_gaps(), 0);
}

/// A program that went on at the bound without its hooks is named, and so is
/// each that could use the same file until it has them.
#[test]
fn member_stop_without_hooks_names_who_went_on() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let StoppedMapper { pid, mut io, mut engine, .. } = stopped_mapper(&fixture);
    holding_engine(&mut engine);
    let mut session = ScriptedSession::default();
    hold_mapper(&mut engine, &mut io, &mut session);
    engine.service_learned_files();
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(engine.member_stops_held(), "no stamps: the hold waits");
    an_unread_program_ends(&mut engine, 4_100_000_000);
    assert_eq!(engine.pid_descendant_gaps(), 0, "the file still stops");
    let bound = 10 + super::member_stop::MEMBER_STOP_HOLD_NS;
    engine.service_member_stops(&mut io, &mut session, Some(bound));
    assert_eq!(engine.member_stop_stats_for_test().timed_out, 1);
    an_unread_program_ends(&mut engine, pid);
    an_unread_program_ends(&mut engine, 4_100_000_001);
    assert_eq!(engine.pid_descendant_gaps(), 2);
    // The hooks come late: who starts after that is complete again.
    let slots = session.attached_requests.iter().flatten();
    let slots: Vec<u32> = slots.map(|(slot, _, _)| *slot).collect();
    assert!(!slots.is_empty(), "the apply attached slots");
    for slot in slots {
        session.scripted_stamps.insert(slot, 5);
        session.scripted_links.insert(slot);
    }
    engine.service_member_stops(&mut io, &mut session, Some(bound + 10));
    let now = crate::attach::monotonic_ns().unwrap();
    (engine.unseen).listed(&BTreeSet::new(), Some(now), Some(now + 1), true, |_| None, BTreeSet::new);
    an_unread_program_ends(&mut engine, 4_100_000_002);
    assert_eq!(engine.pid_descendant_gaps(), 2);
}

/// Without the watchdog nobody is stopped any more, for good.
#[test]
fn member_stop_watchdog_loss_names_every_later_program() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let StoppedMapper { mut io, mut engine, .. } = stopped_mapper(&fixture);
    holding_engine(&mut engine);
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    engine.service_member_stops(&mut io, &mut session, Some(30));
    an_unread_program_ends(&mut engine, 4_100_000_000);
    assert_eq!(engine.pid_descendant_gaps(), 1);
}
