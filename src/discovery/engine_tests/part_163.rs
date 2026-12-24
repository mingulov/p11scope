/// A machine that always starts and ends processes ends some of them while a
/// tick builds its plan. They are left out, and the tick goes on: the program
/// with a provider is hooked and armed in the same tick, whether the process
/// that ended had no provider, had one of its own, or was admitted before.
#[test]
fn a_process_that_ends_while_the_plan_is_built_does_not_hold_the_others_up() {
    // Not in a preflight, but after the last one.
    const AT_APPLY: usize = usize::MAX;
    for (which, preflight) in [("plain", 0), ("plain", 1), ("provider", 0), ("provider", 1), ("provider", AT_APPLY), ("retained", 0), ("retained", 1), ("plain", AT_APPLY), ("retained", AT_APPLY), ("retained provider", AT_APPLY), ("retained provider", 0), ("retained provider", 1)] {
        let what = format!("{which}, preflight {preflight}");
        let dir = tempfile::tempdir().expect("a fixture directory");
        let provider = system_scope_build_fixture(dir.path(), "ends-in-tick");
        let other = system_scope_build_fixture(dir.path(), "ends-with-it");
        let driver = system_scope_build_driver(dir.path());
        // Killed and reaped inside a preflight, after the candidate was built.
        let plain = spawn_execed_sleep();
        let owner = system_scope_spawn_loaded(&driver, &other);
        let retained = which.starts_with("retained");
        let ends = if which.ends_with("provider") { owner.pid() } else { plain.pid() };
        let first: &[u32] = if retained { &[ends] } else { &[] };
        let (mut engine, scope) = u07_engine(first, &[provider.clone(), other.clone()]);
        let mut session = ScriptedSession::default();
        u07_tick(&mut engine, &mut session, &mut true);
        assert_eq!(engine.view_table.views.len(), first.len(), "{what}");

        let holder = system_scope_spawn_loaded(&driver, &provider);
        u07_name_members(scope.path(), &[holder.pid(), ends]);
        if preflight == AT_APPLY {
            engine.apply_knobs.end_pid_at_next_apply_for_test = Some(ends);
        } else {
            session.lose_generations_at_preflight((0..preflight).map(|_| None).chain([Some(ends)]));
        }
        let mut additions = true;
        u07_tick(&mut engine, &mut session, &mut additions);

        assert!(additions, "{what}: the tick stays open: {:?}", engine.publish.counters.object_skips);
        assert!(
            engine
                .publish
                .counters
                .object_skips
                .iter()
                .all(|skip| skip.subject != "live discovery generation"),
            "{what}: no refused candidate"
        );
        let named = engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live inventory generation");
        assert_eq!(named, which == "provider", "{what}: the provider nobody hooked is named");
        let view = engine
            .view_table
            .views
            .iter()
            .find(|view| view.pid() == holder.pid())
            .map(ProcessView::id)
            .unwrap_or_else(|| panic!("{what}: the holder is admitted"));
        let (active, _) = u07_provider_slots(&engine, "ends-in-tick.so");
        assert!(!active.is_empty(), "{what}: the holder is hooked");
        assert!(
            !engine.loader_registry.ids_for_view(view).is_empty(),
            "{what}: the holder's loader is armed"
        );
        let (left, _) = u07_provider_slots(&engine, "ends-with-it.so");
        // A process admitted before keeps its hooks and rows until the next
        // tick retires it, so its last calls keep their names.
        assert_eq!(!left.is_empty(), which == "retained provider", "{what}: hooks of the ended one");
        let rows: BTreeSet<_> = engine.publish.modules.iter().map(|row| row.scanned.view).collect();
        let held: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::id).collect();
        assert!(rows.is_subset(&held), "{what}: every row names a view that is held");
        assert_eq!(rows.len(), 1 + usize::from(which == "retained provider"), "{what}: rows");
        assert_eq!(
            engine.view_table.views.iter().any(|view| view.pid() == ends),
            retained,
            "{what}: an ended newcomer gets no view"
        );
        u07_name_members(scope.path(), &[holder.pid()]);
        u07_tick(&mut engine, &mut session, &mut true);
        assert!(
            engine.view_table.views.iter().all(|view| view.pid() != ends),
            "{what}: the next tick lets go of the ended one"
        );
        drop((plain, owner));
    }
}

/// In every tick one new program needs hooks and one process of the same tick
/// ends while the plan is built. No program waits for a later tick. An ended
/// process with a provider of its own costs at most one more rebuild.
#[test]
fn newcomers_are_hooked_in_every_tick_although_one_process_ends_in_each() {
    // How many candidates each tick judges when no process ends.
    let mut quiet = Vec::new();
    for (ends_with, at_apply) in
        [(None, false), (Some(false), false), (Some(true), false), (Some(true), true)]
    {
        let provider_ends = ends_with == Some(true);
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let names: Vec<_> = (0..5).map(|tick| format!("every-tick-{tick}")).collect();
        let providers: Vec<_> = names
            .iter()
            .map(|name| system_scope_build_fixture(dir.path(), name))
            .collect();
        let lost = system_scope_build_fixture(dir.path(), "every-tick-lost");
        let (mut engine, scope) = u07_engine(&[], &[providers.clone(), vec![lost.clone()]].concat());
        let mut session = ScriptedSession::default();
        let (mut holders, mut ended) = (Vec::new(), Vec::new());
        let mut living: Vec<u32> = Vec::new();
        for (tick, name) in names.iter().enumerate() {
            let what = format!("ended process with a provider: {ends_with:?}, at the apply: {at_apply}, tick {tick}");
            let holder = system_scope_spawn_loaded(&driver, &providers[tick]);
            living.push(holder.pid());
            holders.push(holder);
            let ends = if ends_with.is_none() {
                None
            } else if provider_ends {
                ended.push((Some(system_scope_spawn_loaded(&driver, &lost)), None));
                Some(ended.last().unwrap().0.as_ref().unwrap().pid())
            } else {
                ended.push((None, Some(spawn_execed_sleep())));
                Some(ended.last().unwrap().1.as_ref().unwrap().pid())
            };
            u07_name_members(scope.path(), &living.iter().copied().chain(ends).collect::<Vec<_>>());
            let before = session.preflight_targets.borrow().len();
            if at_apply {
                engine.apply_knobs.end_pid_at_next_apply_for_test = ends;
            } else {
                session.lose_generations_at_preflight([None, ends]);
            }
            u07_tick(&mut engine, &mut session, &mut true);
            let judged = session.preflight_targets.borrow().len() - before;
            match ends_with {
                None => quiet.push(judged),
                Some(false) => assert_eq!(judged, quiet[tick], "{what}: no more candidates"),
                Some(true) => assert!(judged <= quiet[tick] + 1, "{what}: {judged} candidates"),
            }
            let (active, _) = u07_provider_slots(&engine, &format!("{name}.so"));
            assert!(!active.is_empty(), "{what}: hooked in its first tick");
            let held: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::pid).collect();
            assert_eq!(held, living.iter().copied().collect(), "{what}: who is held");
        }
        assert!(u07_provider_slots(&engine, "every-tick-lost.so").0.is_empty());
    }
}

/// The number of an ended process that another process got meanwhile is no
/// living process: its old view is left out, and the number is asked for again.
#[test]
fn a_reused_pid_is_left_out_as_an_ended_process() {
    let (before, reused, living) = (spawn_execed_sleep(), spawn_execed_sleep(), spawn_execed_sleep());
    let (mut engine, _scope) = u07_engine(&[], &[]);
    let view = |id, pid| crate::process::reused_process_view_for_test(ProcessViewId::for_test(id), pid);
    engine.view_table.views.push(view(90, before.pid()).unwrap());
    let kept = ProcessView::open(ProcessViewId::for_test(92), living.pid()).unwrap();
    let mut new_views: Vec<InventoryNewView> = [view(91, reused.pid()).unwrap(), kept]
        .into_iter()
        .map(|view| (view, Vec::new(), PinnedObjects::empty()))
        .collect();
    let none = BTreeSet::new();
    let mut candidate = engine
        .inventory_candidate(&none, &[], &new_views, Vec::new(), &none)
        .unwrap();
    let session = ScriptedSession::default();
    let mut admission =
        engine.inventory_candidate_admission(&session, &candidate, &none, &new_views, &none);
    assert_eq!(
        admission.stale_views,
        BTreeSet::from([ProcessViewId::for_test(90), ProcessViewId::for_test(91)])
    );
    let (mut pids, mut ended) = (BTreeSet::from([reused.pid(), living.pid()]), none.clone());
    let left = engine.leave_out_ended(
        &mut admission,
        &mut candidate,
        &mut new_views,
        &mut pids,
        &mut Vec::new(),
        &mut BTreeSet::new(),
        &mut ended,
        &mut BTreeSet::new(),
        "",
    );
    assert!(left.is_some() && admission.stale_views.is_empty());
    assert_eq!(ended, BTreeSet::from([ProcessViewId::for_test(90)]));
    assert_eq!(pids, BTreeSet::from([living.pid()]));
    assert_eq!(new_views.len(), 1);
    assert_eq!(candidate.views, BTreeSet::from([ProcessViewId::for_test(92)]));
    assert!(engine.refresh_queue.contains_key(&reused.pid()));
}
