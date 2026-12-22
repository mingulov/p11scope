/// Descriptors run out while the hooks of a provider are attached. The hooks
/// that got none are tried again: by the next record for the same table, and
/// by the ticks alone when no record comes. Two attempts that fail alike leave
/// the same cut plan, and that must not pass for a finished one.
#[test]
fn hooks_held_back_for_descriptors_are_attached_once_some_are_free() {
    for by_record in [true, false] {
        let what = if by_record { "a repeated record" } else { "ticks only" };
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
