/// The process that ends while the hooks are attached maps the same provider
/// as a newcomer. The newcomer keeps every hook; only the ended one's rows go.
#[test]
fn a_newcomer_keeps_the_provider_it_shares_with_a_process_that_ends() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "shared-newcomer");
    let driver = system_scope_build_driver(dir.path());
    let survivor = system_scope_spawn_loaded(&driver, &provider);
    let ends = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, scope) =
        u07_engine(&[survivor.pid(), ends.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::losing_generation_at_attach(ends.pid());
    u07_tick(&mut engine, &mut session, &mut true);
    let hooks = session.attached_slots.iter().sum::<usize>();
    assert!(hooks > 0, "the first tick attached hooks");
    let check = |engine: &Engine, what: &str| {
        let held: Vec<_> = engine.view_table.views.iter().map(ProcessView::pid).collect();
        assert_eq!(held, [survivor.pid()], "{what}: who is held");
        let view = engine.view_table.views[0].id();
        assert!(!engine.publish.modules.is_empty(), "{what}");
        assert!(
            engine.publish.modules.iter().all(|row| row.scanned.view == view),
            "{what}: every row names the survivor"
        );
        let (active, _) = u07_provider_slots(engine, "shared-newcomer.so");
        assert_eq!(active.len(), hooks, "{what}: every hook");
        assert!(
            active.iter().all(|slot| engine.publish.plan.module_of_slot(*slot).is_some()),
            "{what}: every hook has its provider"
        );
    };
    check(&engine, "the tick with the loss");
    u07_name_members(scope.path(), &[survivor.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    check(&engine, "the next tick");
    let view = engine.view_table.views[0].id();
    assert!(!engine.loader_registry.ids_for_view(view).is_empty(), "armed");
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        hooks,
        "nothing was attached twice"
    );
}

/// Several newcomers in the tick in which another process ends: those whose
/// hooks all went in are kept, the one that misses a hook is undone alone and
/// comes back whole in the next tick. One more newcomer that ends in the same
/// tick takes only its own sources with it.
#[test]
fn each_newcomer_of_a_tick_with_a_loss_is_judged_alone() {
    for newcomer_ends in [false, true] {
        let what = format!("a newcomer ends too: {newcomer_ends}");
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let names = ["alone-a", "alone-b", "alone-c", "alone-d"];
        let providers = names.map(|name| system_scope_build_fixture(dir.path(), name));
        let programs: Vec<_> = providers
            .iter()
            .map(|provider| system_scope_spawn_loaded(&driver, provider))
            .collect();
        let pids: Vec<_> = programs.iter().map(|program| program.pid()).collect();
        let slots = |engine: &Engine, name: &str| {
            u07_provider_slots(engine, &format!("{name}.so")).0
        };
        // Which cell each provider gets, from a tick without a loss.
        let (mut quiet, _scope) = u07_engine(&pids, &providers);
        u07_tick(&mut quiet, &mut ScriptedSession::default(), &mut true);
        let wanted = names.map(|name| slots(&quiet, name));
        assert!(wanted.iter().all(|slots| !slots.is_empty()), "{what}: {wanted:?}");

        let plain = spawn_execed_sleep();
        let members: Vec<_> = pids.iter().copied().chain([plain.pid()]).collect();
        let (mut engine, scope) = u07_engine(&members, &providers);
        let mut session = ScriptedSession::losing_generation_at_attach(plain.pid());
        if newcomer_ends {
            session.lose_generation_at_attach(pids[3]);
        }
        session.fail_target_slots([wanted[1][0]]);
        u07_tick(&mut engine, &mut session, &mut true);
        let held = |engine: &Engine| -> BTreeSet<u32> {
            engine.view_table.views.iter().map(ProcessView::pid).collect()
        };
        let mut kept = BTreeSet::from([pids[0], pids[2]]);
        if !newcomer_ends {
            kept.insert(pids[3]);
        }
        assert_eq!(held(&engine), kept, "{what}: who is kept");
        for (index, name) in names.iter().enumerate() {
            let whole = kept.contains(&pids[index]);
            let expected = if whole { wanted[index].len() } else { 0 };
            assert_eq!(slots(&engine, name).len(), expected, "{what}: {name}");
        }
        let views: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::id).collect();
        let rows: BTreeSet<_> =
            engine.publish.modules.iter().map(|row| row.scanned.view).collect();
        assert_eq!(rows, views, "{what}: rows name exactly the kept ones");

        session.fail_target_slots([]);
        let living: Vec<_> = pids[..if newcomer_ends { 3 } else { 4 }].to_vec();
        u07_name_members(scope.path(), &living);
        u07_tick(&mut engine, &mut session, &mut true);
        assert_eq!(held(&engine), living.iter().copied().collect(), "{what}: next tick");
        for (index, name) in names.iter().enumerate().take(living.len()) {
            assert_eq!(slots(&engine, name).len(), wanted[index].len(), "{what}: {name}");
        }
        for view in &engine.view_table.views {
            assert!(
                !engine.loader_registry.ids_for_view(view.id()).is_empty(),
                "{what}: {} is armed",
                view.pid()
            );
        }
    }
}

/// Leaving an ended process out of a plan moves the hooks of the others to
/// other cells. A newcomer that misses a hook in its new cell is not whole,
/// and the next tick hooks it.
#[test]
fn a_newcomer_whose_hooks_moved_is_judged_by_its_new_cells() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let driver = system_scope_build_driver(dir.path());
    let gone = system_scope_build_fixture(dir.path(), "moved-a");
    let stays = system_scope_build_fixture(dir.path(), "moved-b");
    let ends = system_scope_spawn_loaded(&driver, &gone);
    let (mut engine, scope) = u07_engine(&[ends.pid()], &[gone, stays.clone()]);
    let mut session = ScriptedSession::default();
    // It is held, but no descriptor was free for any of its hooks.
    session.fail_target_slots(0..4096);
    session.exhaust_target_slots(0..4096);
    u07_tick(&mut engine, &mut session, &mut true);
    assert_eq!(engine.view_table.views.len(), 1, "it is held");
    assert!(engine.publish.plan.slots.is_empty(), "its cells were given back");

    let newcomer = system_scope_spawn_loaded(&driver, &stays);
    // Only after a loss during the attach is each newcomer judged alone.
    let plain = spawn_execed_sleep();
    session.lose_generation_at_attach(plain.pid());
    u07_name_members(scope.path(), &[ends.pid(), newcomer.pid(), plain.pid()]);
    engine.apply_knobs.end_pid_at_next_apply_for_test = Some(ends.pid());
    session.exhaust_target_slots([]);
    session.fail_target_slots([0]);
    let before = session.attached_requests.len();
    u07_tick(&mut engine, &mut session, &mut true);
    let asked = &session.attached_requests[before];
    let cells: Vec<u32> = asked.iter().map(|(cell, _, _)| *cell).collect();
    assert_eq!(cells, (0..cells.len() as u32).collect::<Vec<_>>(), "the hooks moved down");
    let held = |engine: &Engine| engine.view_table.views.iter().any(|v| v.pid() == newcomer.pid());
    assert!(!held(&engine), "a hook is missing: it is not published");

    session.fail_target_slots([]);
    u07_name_members(scope.path(), &[newcomer.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(held(&engine), "the next tick takes it");
    assert_eq!(u07_provider_slots(&engine, "moved-b.so").0.len(), cells.len(), "every hook");
}
