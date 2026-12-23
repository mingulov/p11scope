/// Descriptors run out while the hooks of a provider are attached. The hooks
/// that got none are tried again: by the next record for the same table, and
/// by the ticks alone when no record comes. Two attempts that fail alike leave
/// the same cut plan, and that must not pass for a finished one.
#[test]
fn hooks_held_back_for_descriptors_are_attached_once_some_are_free() {
    for (what, by_record, named) in [
        ("a repeated record", true, false),
        ("ticks only", false, false),
        ("ticks only, one named process", false, true),
    ] {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let provider = system_scope_build_fixture(dir.path(), "held-back");
        let driver = system_scope_build_driver(dir.path());
        let holder = system_scope_spawn_loaded(&driver, &provider);
        // The full number of hooks, from a capture that lacks nothing.
        let (mut engine, _scope) =
            u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
        u07_tick(&mut engine, &mut ScriptedSession::default(), &mut true);
        let all = u07_provider_slots(&engine, "held-back.so").0.len();
        assert!(all > 3, "{what}: the provider has {all} hooks");

        let (mut engine, _scope) =
            u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
        let mut session = ScriptedSession::default();
        session.stamp_attached_slots = Some(1);
        session.fail_target_slots(3..4096);
        session.exhaust_target_slots(3..4096);
        u07_tick(&mut engine, &mut session, &mut true);
        assert!(!engine.discovery_shallow_idle(), "{what}: hooks that wait are work");
        if named {
            engine.inputs.scope = Scope::Pid(holder.pid());
        }
        let hooked = |engine: &Engine, session: &ScriptedSession| {
            u07_provider_slots(engine, "held-back.so")
                .0
                .iter()
                .filter(|slot| session.has_slot_link(**slot))
                .count()
        };
        assert_eq!(hooked(&engine, &session), 3, "{what}: the rest got no descriptor");

        let record = |engine: &mut Engine, session: &mut ScriptedSession| {
            let mut table = engine
                .publish
                .modules
                .iter()
                .find(|module| !module.scanned.tables.is_empty())
                .expect("the provider's row")
                .scanned
                .clone();
            table.tables.truncate(1);
            let applied = engine.apply_lowered_module(
                table,
                0,
                crate::attach::monotonic_ns().unwrap(),
                session,
                &mut true,
                &mut PendingViewRetirements::new(),
            );
            assert!(applied.is_ok());
        };
        let attempts = |session: &ScriptedSession| session.attached_requests.len();
        let before = attempts(&session);
        for _ in 0..10 {
            if by_record {
                record(&mut engine, &mut session);
            } else {
                u07_tick(&mut engine, &mut session, &mut true);
            }
            assert_eq!(hooked(&engine, &session), 3, "{what}: still none free");
            assert!(!engine.publish.rebuild_is_stable(), "{what}: hooks are owed");
        }
        if !by_record {
            // The pause before the next attempt doubles each time: two ticks
            // after the setup's attempts, then four, then eight.
            assert_eq!(attempts(&session) - before, 2, "{what}: attempts in ten ticks");
        }
        let rows = engine
            .publish
            .plan
            .skipped
            .iter()
            .filter(|skip| skip.reason.starts_with("no file descriptor was free"))
            .count();
        assert_eq!(rows, 1, "{what}: one row, however often it was tried");

        session.fail_target_slots([]);
        session.exhaust_target_slots([]);
        if by_record {
            record(&mut engine, &mut session);
        } else {
            for _ in 0..16 {
                u07_tick(&mut engine, &mut session, &mut true);
            }
        }
        assert_eq!(hooked(&engine, &session), all, "{what}: every hook");
        let done = attempts(&session);
        for _ in 0..4 {
            u07_tick(&mut engine, &mut session, &mut true);
        }
        assert_eq!(attempts(&session), done, "{what}: nothing is left to try");
    }
}

/// Descriptors run out while the capture starts. The hooks that got none are
/// named and wait like those of a later tick; one of them got only one of its
/// two probes, and that one is given back.
#[test]
fn hooks_without_a_descriptor_at_the_start_are_attached_later() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "start-short");
    let driver = system_scope_build_driver(dir.path());
    let holder = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
    u07_tick(&mut engine, &mut ScriptedSession::default(), &mut true);
    let all = u07_provider_slots(&engine, "start-short.so").0;
    assert!(all.len() > 4, "{all:?}");

    let mut session = ScriptedSession::default();
    session.stamp_attached_slots = Some(1);
    session.scripted_links.extend(&all[..4]);
    session.exhaust_target_slots(all[3]..4096);
    session.fail_target_slots(all[3]..4096);
    engine.hold_back_unhooked_at_start(&mut session);
    assert_eq!(session.failed_cleanup_slot_indices, [vec![all[3]]], "the single probe");
    session.scripted_links.remove(&all[3]);
    assert_eq!(u07_provider_slots(&engine, "start-short.so").0, all[..3], "active hooks");
    let named = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.starts_with("no file descriptor was free"))
        .count();
    assert_eq!(named, 1, "one row");

    for _ in 0..4 {
        u07_tick(&mut engine, &mut session, &mut true);
        assert_eq!(u07_provider_slots(&engine, "start-short.so").0, all[..3], "none is free");
    }
    session.fail_target_slots([]);
    session.exhaust_target_slots([]);
    for _ in 0..16 {
        u07_tick(&mut engine, &mut session, &mut true);
    }
    let now = u07_provider_slots(&engine, "start-short.so").0;
    assert_eq!(now, all, "every hook, each in its own cell");
    assert!(now.iter().all(|slot| session.has_slot_link(*slot)), "each has its probes");
    assert!(!engine.publish.hooks_are_held_back());
}

/// An attempt that is refused before it attaches anything waits before the
/// next one like an attempt that finds no descriptor.
#[test]
fn a_refused_attempt_for_held_back_hooks_is_not_repeated_in_every_tick() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "refused-retry");
    let driver = system_scope_build_driver(dir.path());
    let holder = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    session.stamp_attached_slots = Some(1);
    session.fail_target_slots(3..4096);
    session.exhaust_target_slots(3..4096);
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(engine.publish.hooks_are_held_back());

    session.fail_target_slots([]);
    session.exhaust_target_slots([]);
    session.refuse_preflights([true; 1000]);
    let before = session.preflight_targets.borrow().len();
    let mut busy = 0;
    for _ in 0..32 {
        let judged = session.preflight_targets.borrow().len();
        u07_tick(&mut engine, &mut session, &mut true);
        busy += usize::from(session.preflight_targets.borrow().len() > judged);
    }
    assert!(session.preflight_targets.borrow().len() > before, "it is tried");
    assert!(busy <= 5, "{busy} of 32 ticks tried it");

    session.refuse_preflights([]);
    for _ in 0..16 {
        u07_tick(&mut engine, &mut session, &mut true);
    }
    let (active, _) = u07_provider_slots(&engine, "refused-retry.so");
    assert!(active.len() > 3 && active.iter().all(|slot| session.has_slot_link(*slot)));
    assert!(!engine.publish.hooks_are_held_back(), "every hook is in");
}
