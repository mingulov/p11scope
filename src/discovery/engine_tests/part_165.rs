/// A program with a provider of its own ends and the capture goes on. Nobody
/// uses its file any more: that its plan rows leave is no loss, and what the
/// capture knows of the provider stays, so its calls keep their name.
#[test]
fn a_provider_whose_last_user_ended_leaves_no_gap() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let ends = system_scope_build_fixture(dir.path(), "user-ends");
    let stays = system_scope_build_fixture(dir.path(), "user-stays");
    let driver = system_scope_build_driver(dir.path());
    let (mut engine, scope) = u07_engine(&[], &[ends.clone(), stays.clone()]);
    let mut session = ScriptedSession::default();
    let user = system_scope_spawn_loaded(&driver, &ends);
    let other = system_scope_spawn_loaded(&driver, &stays);
    u07_name_members(scope.path(), &[user.pid(), other.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    let known = |engine: &Engine| {
        engine
            .publish
            .discovery
            .modules
            .iter()
            .filter(|module| module.path.ends_with("user-ends.so"))
            .count()
    };
    assert!(!u07_provider_slots(&engine, "user-ends.so").0.is_empty(), "hooked");
    assert_eq!(known(&engine), 1);

    let mut user = user;
    user.child.kill().expect("end the program");
    user.child.wait().expect("reap it");
    u07_name_members(scope.path(), &[other.pid()]);
    let mut late = Vec::new();
    for tick in 0..3 {
        // Each tick has something to do, so that each builds a plan.
        late.push(system_scope_spawn_loaded(&driver, &stays));
        let members: Vec<_> = late.iter().map(|late| late.pid()).chain([other.pid()]).collect();
        u07_name_members(scope.path(), &members);
        u07_tick(&mut engine, &mut session, &mut true);
        // The rows are carried past their last user for one tick.
        let hooked = !u07_provider_slots(&engine, "user-ends.so").0.is_empty();
        assert!(tick == 0 || !hooked, "tick {tick}: let go");
        let gaps: Vec<_> = engine
            .publish
            .plan
            .skipped
            .iter()
            .filter(|skip| skip.subject == PLANNED_OBJECT_WITHOUT_PIN_SUBJECT)
            .collect();
        assert!(gaps.is_empty(), "tick {tick}: {gaps:?}");
        assert_eq!(known(&engine), 1, "tick {tick}: the provider stays known");
        assert!(!u07_provider_slots(&engine, "user-stays.so").0.is_empty(), "tick {tick}");
    }

    // A later program that maps the same file is hooked and named again.
    let again = system_scope_spawn_loaded(&driver, &ends);
    u07_name_members(scope.path(), &[other.pid(), again.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    let view = engine
        .view_table
        .views
        .iter()
        .find(|view| view.pid() == again.pid())
        .map(ProcessView::id)
        .expect("the later program is admitted");
    assert!(!u07_provider_slots(&engine, "user-ends.so").0.is_empty(), "hooked again");
    assert!(
        engine
            .publish
            .modules
            .iter()
            .any(|row| row.scanned.view == view && row.scanned.path.ends_with("user-ends.so")),
        "named again"
    );
    assert_eq!(known(&engine), 1, "still one provider");
}

/// A later program maps the file before its last user ends. Once that program
/// is scanned, in the same tick or later, the file has every hook, and nothing
/// says that its calls are lost; when it ends too, the file leaves quietly.
#[test]
fn a_provider_that_a_later_program_took_over_is_hooked() {
    for scanned_at_once in [true, false] {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let shared = system_scope_build_fixture(dir.path(), "taken-over");
        let stays = system_scope_build_fixture(dir.path(), "user-stays");
        let driver = system_scope_build_driver(dir.path());
        let (mut engine, scope) = u07_engine(&[], &[shared.clone(), stays.clone()]);
        let mut session = ScriptedSession::default();
        let mut user = system_scope_spawn_loaded(&driver, &shared);
        let other = system_scope_spawn_loaded(&driver, &stays);
        u07_name_members(scope.path(), &[user.pid(), other.pid()]);
        u07_tick(&mut engine, &mut session, &mut true);
        let hooks = u07_provider_slots(&engine, "taken-over.so").0;
        assert!(!hooks.is_empty(), "hooked");

        let mut later = system_scope_spawn_loaded(&driver, &shared);
        user.child.kill().expect("end the first program");
        user.child.wait().expect("reap it");
        let mut check = |engine: &mut Engine, members: &[u32], seen: bool, what: &str| {
            u07_name_members(scope.path(), members);
            u07_tick(engine, &mut session, &mut true);
            let what = format!("scanned at once: {scanned_at_once}, {what}");
            let gaps = |skips: &[Skipped]| {
                skips
                    .iter()
                    .filter(|skip| skip.subject == PLANNED_OBJECT_WITHOUT_PIN_SUBJECT)
                    .count()
            };
            assert_eq!(gaps(&engine.publish.plan.skipped), 0, "{what}");
            let now = u07_provider_slots(engine, "taken-over.so").0;
            if seen {
                assert_eq!(now.len(), hooks.len(), "{what}: every hook");
            }
        };
        if !scanned_at_once {
            // The kernel lists a member without a number: the later program is
            // there and cannot be looked at yet.
            for tick in 0..3 {
                check(&mut engine, &[other.pid(), 0], false, &format!("unseen, tick {tick}"));
            }
        }
        for tick in 0..2 {
            check(&mut engine, &[other.pid(), later.pid()], true, &format!("seen, tick {tick}"));
        }
        later.child.kill().expect("end the later program");
        later.child.wait().expect("reap it");
        u07_name_members(scope.path(), &[other.pid()]);
        for _ in 0..3 {
            u07_tick(&mut engine, &mut session, &mut true);
        }
        assert!(u07_provider_slots(&engine, "taken-over.so").0.is_empty(), "let go");
        assert!(
            engine
                .publish
                .plan
                .skipped
                .iter()
                .all(|skip| skip.subject != PLANNED_OBJECT_WITHOUT_PIN_SUBJECT),
            "scanned at once: {scanned_at_once}: it leaves quietly"
        );
    }
}

/// A gap stays in the history and each rebuilt plan carries it again. The
/// operator is told of it once.
#[test]
fn a_gap_is_told_once() {
    let gap = |reason: &str| Skipped {
        subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
        reason: reason.into(),
    };
    let mut told = BTreeSet::new();
    let first = [gap("one file")];
    assert_eq!(publish::untold_gaps(&mut told, &first).len(), 1);
    assert!(publish::untold_gaps(&mut told, &first).is_empty(), "a rebuild");
    let both = [gap("one file"), gap("another file")];
    let new = publish::untold_gaps(&mut told, &both);
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].reason, "another file");
}
