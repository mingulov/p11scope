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
