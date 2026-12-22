/// A program may ask for the function list again and again. Once a rebuild has
/// repeated the committed plan, the same record rebuilds and commits nothing;
/// anything new, or anything that a rebuild would find changed, still does.
/// Every commit moves the publication revision, so that counts them.
#[test]
fn a_repeated_table_record_rebuilds_only_for_news() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "repeated-record");
    let driver = system_scope_build_driver(dir.path());
    let mut holder = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    let (active, _) = u07_provider_slots(&engine, "repeated-record.so");
    assert!(!active.is_empty(), "the provider is planned");
    session.scripted_links.extend(&active);

    let record = |engine: &Engine| {
        let mut table = engine
            .publish
            .modules
            .iter()
            .find(|module| !module.scanned.tables.is_empty())
            .expect("the provider's row")
            .scanned
            .clone();
        table.tables.truncate(1);
        table
    };
    // How many commits this record made.
    let send = |engine: &mut Engine, session: &mut ScriptedSession, table: ScannedModule| {
        let before = engine.publish.revision();
        let applied = engine.apply_lowered_module(
            table,
            0,
            crate::attach::monotonic_ns().unwrap(),
            session,
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        assert!(applied.is_ok());
        engine.publish.revision() != before
    };
    let settle = |engine: &mut Engine, session: &mut ScriptedSession| {
        let table = record(engine);
        for _ in 0..4 {
            if !send(engine, session, table.clone()) {
                return;
            }
        }
        panic!("a repeated record never stops rebuilding");
    };

    settle(&mut engine, &mut session);
    for _ in 0..8 {
        let table = record(&engine);
        assert!(!send(&mut engine, &mut session, table), "nothing is new");
    }

    let mut other_table = record(&engine);
    other_table.tables[0].entries.pop();
    assert!(send(&mut engine, &mut session, other_table), "another table");
    settle(&mut engine, &mut session);

    let mut flagged = record(&engine);
    flagged.tables[0].live_return = !flagged.tables[0].live_return;
    let news = flagged.tables[0].live_return;
    assert_eq!(
        send(&mut engine, &mut session, flagged),
        news,
        "a table first returned by a call"
    );
    settle(&mut engine, &mut session);

    engine.publish.note_plan_moved();
    let table = record(&engine);
    assert!(
        send(&mut engine, &mut session, table),
        "the plan moved since the last proved rebuild"
    );
    settle(&mut engine, &mut session);

    let table = record(&engine);
    session.scripted_links.remove(&active[0]);
    assert!(
        send(&mut engine, &mut session, table),
        "a planned hook is not in place"
    );
    session.scripted_links.insert(active[0]);
    settle(&mut engine, &mut session);

    let rows = engine.publish.modules.iter().map(|row| row.scanned.clone()).collect::<Vec<_>>();
    let pins = engine.publish.pinned.clone();
    assert!(engine.record_brings_nothing(&rows, &pins, &session));
    holder.reap().unwrap();
    assert!(
        !engine.record_brings_nothing(&rows, &pins, &session),
        "a mapped process ended"
    );
}
