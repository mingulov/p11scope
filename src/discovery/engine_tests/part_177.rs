/// What discovery spent, in counted steps and not in time, so that a loaded
/// machine measures the same as a quiet one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpentWork {
    scans: u64,
    plan_builds: u64,
    checked_plans: usize,
    commits: u64,
}

impl SpentWork {
    const NONE: Self = Self { scans: 0, plan_builds: 0, checked_plans: 0, commits: 0 };

    fn so_far(engine: &Engine, session: &ScriptedSession) -> Self {
        Self {
            scans: engine.turnover.deep_scans(),
            // Every plan a tick builds ends in one such step.
            plan_builds: engine
                .stage_timings
                .ops()
                .iter()
                .find(|(step, ..)| *step == "live_merge_tail")
                .map_or(0, |(.., times)| *times),
            checked_plans: session.preflight_targets.borrow().len(),
            commits: engine.publish.revision(),
        }
    }

    /// The work of one tick.
    fn of_tick(engine: &mut Engine, session: &mut ScriptedSession) -> Self {
        let before = Self::so_far(engine, session);
        u07_tick(engine, session, &mut true);
        let after = Self::so_far(engine, session);
        Self {
            scans: after.scans - before.scans,
            plan_builds: after.plan_builds - before.plan_builds,
            checked_plans: after.checked_plans - before.checked_plans,
            commits: after.commits - before.commits,
        }
    }
}

/// How long a program runs unseen depends on the work between its start and
/// its hooks. That is one tick with one scan, of the new program only, and it
/// does not grow with the programs that are known already. A tick in which
/// nothing is new scans nothing and builds no plan, so it cannot hold up the
/// tick that finds the next program.
#[test]
fn a_new_program_is_hooked_in_one_tick_whose_work_does_not_grow_with_the_known_ones() {
    let mut first_ticks = Vec::new();
    for known in [2, 9] {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let shared = system_scope_build_fixture(dir.path(), "known-program");
        let fresh = system_scope_build_fixture(dir.path(), "new-program");
        let holders: Vec<_> =
            (0..known).map(|_| system_scope_spawn_loaded(&driver, &shared)).collect();
        let mut living: Vec<u32> = holders.iter().map(|holder| holder.pid()).collect();
        let (mut engine, scope) = u07_engine(&living, &[shared.clone(), fresh.clone()]);
        // As in the shipped program; the other tests build every plan anew.
        engine.set_enable_candidate_reuse_for_test(true);
        let mut session = ScriptedSession::default();

        let first = SpentWork::of_tick(&mut engine, &mut session);
        assert_eq!(first.scans, known as u64, "one scan for each program: {first:?}");
        for quiet in 0..5 {
            let spent = SpentWork::of_tick(&mut engine, &mut session);
            assert_eq!(spent, SpentWork::NONE, "{known} known, quiet tick {quiet}");
        }

        let newcomer = system_scope_spawn_loaded(&driver, &fresh);
        living.push(newcomer.pid());
        u07_name_members(scope.path(), &living);
        let spent = SpentWork::of_tick(&mut engine, &mut session);
        let (hooked, _) = u07_provider_slots(&engine, "new-program.so");
        assert!(!hooked.is_empty(), "{known} known: hooked in its first tick");
        assert_eq!(spent.scans, 1, "{known} known: only the new program is scanned: {spent:?}");
        first_ticks.push(spent);
        for quiet in 0..5 {
            let spent = SpentWork::of_tick(&mut engine, &mut session);
            assert_eq!(spent, SpentWork::NONE, "{known} known, quiet tick {quiet} after the new one");
        }
    }
    assert_eq!(first_ticks[0], first_ticks[1], "the work for a new program");
    // At least one, or the count no longer sees the plans being built.
    assert!((1..=2).contains(&first_ticks[0].plan_builds), "{first_ticks:?}");
}

/// Two containers use one file. The first one ends, and that is told by its
/// exit or by the next walk: the object stays, with every hook.
#[test]
fn the_first_container_ends_and_the_file_stays_hooked_for_the_other() {
    for by_exit in [true, false] {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let (mut engine, mut first, object, _) = engine_with_overlay(104);
        engine.inputs.scope = Scope::System;
        overlay_pin_as_opened(&mut engine.publish.pinned);
        let mut second = overlay_module(overlay_key(102));
        first.view = ProcessViewId::for_test(104);
        second.view = ProcessViewId::for_test(102);
        let scan = |module: &ScannedModule| {
            let mut pins = overlay_pins(&[(module.key, OVERLAY_SHA, 1)]);
            own_all_raws(&mut pins);
            overlay_pin_as_opened(&mut pins);
            pins.prove_scanned_entries_for_test(std::slice::from_ref(module));
            (module.view, vec![module.clone()], pins)
        };
        let opened = |module: &ScannedModule| {
            let view = ProcessView::open(module.view, std::process::id()).unwrap();
            let (_, modules, pins) = scan(module);
            (view, modules, pins)
        };
        let commit = |engine: &mut Engine, candidate: LiveCandidate, step: &str| {
            let hooked = candidate.plan.slots.iter().filter(|slot| candidate.plan.is_active(slot.index));
            let hooked: BTreeSet<_> = hooked.map(|slot| slot.object).collect();
            let delta = &candidate.delta;
            let work = (delta.new.len(), delta.replace.len(), delta.retire.len());
            let rows: Vec<_> = candidate.modules.iter().map(|it| (it.scanned.view, it.object)).collect();
            assert_eq!((hooked, work), (BTreeSet::from([object]), (0, 0, 0)), "{step} {by_exit}: {rows:?}");
            assert!(rows.iter().all(|(_, it)| *it == object), "{step} {by_exit}: {rows:?}");
            engine.publish.plan = candidate.plan;
            engine.publish.pinned = candidate.pinned;
            engine.publish.modules = candidate.modules;
            engine.refresh_held_view_ids();
        };
        // The provider goes by the same number, so its hooks are not set anew.
        let provider = |engine: &Engine| {
            let slots = engine.publish.plan.slots.iter();
            let ids: BTreeSet<_> = slots.flat_map(|slot| slot.module_ids.clone()).collect();
            (ids, engine.publish.pinned.owned_timing_key(object).unwrap())
        };
        let mut known = None;
        let none = BTreeSet::new();
        for module in [&first, &second] {
            let candidate = engine
                .inventory_candidate(&none, &[], &[opened(module)], Vec::new(), &none)
                .unwrap();
            commit(&mut engine, candidate, "a program is found");
            known.get_or_insert_with(|| provider(&engine));
            engine.view_table.views.push(opened(module).0);
        }

        let ended = BTreeSet::from([first.view]);
        let candidate = match by_exit {
            true => engine.conservative_candidate(&ended, &BTreeSet::new()),
            false => engine.inventory_candidate(&ended, &[], &[], Vec::new(), &none),
        };
        commit(&mut engine, candidate.unwrap(), "the first ended");
        engine.view_table.views.retain(|view| view.id() != first.view);
        for _ in 0..3 {
            let candidate = engine.inventory_candidate(&none, &[], &[], Vec::new(), &none).unwrap();
            commit(&mut engine, candidate, "nothing happens");
            let candidate = engine
                .inventory_candidate(&none, &[scan(&second)], &[], Vec::new(), &none)
                .unwrap();
            commit(&mut engine, candidate, "the second is scanned again");
        }
        assert_eq!(Some(provider(&engine)), known, "{by_exit}");
    }
}

/// The kernel gives no answer for two files. That is told once, and a tick that
/// brings nothing new still builds no plan.
#[test]
fn files_without_an_answer_do_not_make_a_quiet_tick_build_a_plan() {
    let_kernel_say_for_test(ScriptedAnswer::Unavailable(OVERLAY_SHA));
    let (mut engine, _, _, _) = engine_with_overlay(104);
    engine.inputs.scope = Scope::System;
    overlay_pin_as_opened(&mut engine.publish.pinned);
    let mut second = overlay_module(overlay_key(102));
    second.view = ProcessViewId::for_test(102);
    let mut pins = overlay_pins(&[(second.key, OVERLAY_SHA, 1)]);
    let dir = tempfile::tempdir().unwrap();
    crate::discovery::identity::test_fixture::reback(&mut pins, &crate::discovery::identity::test_fixture::backing_file(&dir, "second.so"));
    own_all_raws(&mut pins);
    overlay_pin_as_opened(&mut pins);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&second));
    let view = || ProcessView::open(second.view, std::process::id()).unwrap();
    let none = BTreeSet::new();
    let new = [(view(), vec![second.clone()], pins)];
    let candidate = engine.inventory_candidate(&none, &[], &new, Vec::new(), &none).unwrap();
    engine.publish.plan = candidate.plan;
    engine.publish.pinned = candidate.pinned;
    engine.publish.modules = candidate.modules;
    engine.view_table.views.push(view());
    engine.publish.plan_rebuild_stable = true;
    let told = engine.publish.scan_counters().object_skips.len();
    assert_eq!(told, 1, "{:?}", engine.publish.scan_counters().object_skips);

    let quiet = engine.inventory_candidate(&none, &[], &[], Vec::new(), &none).unwrap();
    assert!(quiet.modules_unchanged, "the plan was built anew");
    assert_eq!(engine.publish.scan_counters().object_skips.len(), told);
}
