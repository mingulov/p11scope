/// A scan hooks a provider without any call that led to it, so the time of that
/// attach stays unknown. A later call reports a function that has no hook yet.
/// Calls to it are not counted until its hook is in place; the report names
/// that time, and keeps it.
#[test]
fn the_time_until_a_reported_function_is_hooked_is_named() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let driver = system_scope_build_driver(dir.path());
    let provider = system_scope_build_fixture(dir.path(), "reported-late");
    let holder = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    session.stamp_attached_slots = Some(1);
    session.fail_target_slots(3..4096);
    session.exhaust_target_slots(3..4096);
    u07_tick(&mut engine, &mut session, &mut true);
    session.fail_target_slots(std::iter::empty());
    session.exhaust_target_slots(std::iter::empty());
    assert_eq!(engine.capture_facts().attach_gap_ms(), None, "nothing led to the scan");

    let mut table = engine
        .publish
        .modules()
        .iter()
        .find(|module| !module.scanned.tables.is_empty())
        .expect("the provider's row")
        .scanned
        .clone();
    table.tables.truncate(1);
    let called = crate::attach::monotonic_ns().unwrap();
    session.stamp_attached_slots = Some(called + 70_000_000);
    let applied = engine.apply_lowered_module(
        table,
        0,
        called,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    assert!(applied.is_ok());
    assert_eq!(engine.capture_facts().attach_gap_ms(), Some(70));
    u07_tick(&mut engine, &mut session, &mut true);
    assert_eq!(engine.capture_facts().attach_gap_ms(), Some(70), "it stays");
}
