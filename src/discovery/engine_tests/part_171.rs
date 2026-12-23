/// A hook reports a table while another process has just ended and no tick has
/// seen that yet. The report is about a living process, so its hooks are
/// attached at once and no row says that the report was refused. When the
/// reporting process itself is the one that ended, only its own report is
/// refused, with that row. When nothing proves what became of the other process, the report is
/// refused and the frame adds nothing more.
#[test]
fn a_record_is_applied_although_another_process_just_ended() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        AnotherEnded,
        SubjectEnded,
        AnotherUnproven,
    }
    for case in [Case::AnotherEnded, Case::SubjectEnded, Case::AnotherUnproven] {
        let what = format!("{case:?}");
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let provider = system_scope_build_fixture(dir.path(), "reported");
        let mut holder = system_scope_spawn_loaded(&driver, &provider);
        let plain = system_scope_build_fixture(dir.path(), "unrelated");
        let mut other = system_scope_spawn_loaded(&driver, &plain);
        let (mut engine, _scope) = u07_engine(
            &[holder.pid(), other.pid()],
            &[provider.clone(), plain.clone()],
        );
        // One hook of the provider gets no descriptor, so the record has
        // something to bring.
        let mut session = ScriptedSession::default();
        session.stamp_attached_slots = Some(1);
        session.fail_target_slots(3..4096);
        session.exhaust_target_slots(3..4096);
        u07_tick(&mut engine, &mut session, &mut true);
        session.fail_target_slots(std::iter::empty());
        session.exhaust_target_slots(std::iter::empty());
        let hooked = |engine: &Engine, session: &ScriptedSession| {
            u07_provider_slots(engine, "reported.so")
                .0
                .iter()
                .filter(|slot| session.has_slot_link(**slot))
                .count()
        };
        let before = hooked(&engine, &session);

        match case {
            Case::AnotherEnded => {
                other.child.kill().expect("end it");
                other.child.wait().expect("reap it");
            }
            Case::SubjectEnded => {
                engine.apply_knobs.end_pid_at_next_apply_for_test = Some(holder.pid());
            }
            Case::AnotherUnproven => {
                engine.apply_knobs.lose_proof_at_apply_for_test = Some((other.pid(), 0));
            }
        }
        let mut table = engine
            .publish
            .modules()
            .iter()
            .find(|module| {
                module.scanned.path.ends_with("reported.so") && !module.scanned.tables.is_empty()
            })
            .expect("the provider's row")
            .scanned
            .clone();
        table.tables.truncate(1);
        let position = engine
            .view_table
            .views()
            .iter()
            .position(|view| view.id() == table.view)
            .expect("the provider's process");
        let mut additions = true;
        let applied = engine.apply_lowered_module(
            table,
            position,
            crate::attach::monotonic_ns().unwrap(),
            &mut session,
            &mut additions,
            &mut PendingViewRetirements::new(),
        );
        assert!(applied.is_ok(), "{what}");
        let named = engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation");
        let applied = case == Case::AnotherEnded;
        assert_eq!(named, !applied, "{what}: the gap row");
        assert_eq!(additions, case != Case::AnotherUnproven, "{what}: additions stay open");
        let now = hooked(&engine, &session);
        assert_eq!(now > before, applied, "{what}: {before} hooks, then {now}");
        if case == Case::SubjectEnded {
            // SAFETY: signal 0 only probes whether the pid still exists.
            holder.live = unsafe { libc::kill(holder.pid() as libc::pid_t, 0) } == 0;
        }
    }
}
