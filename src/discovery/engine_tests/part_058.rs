
/// Task 5 (ABC carry-forward), live tick. Same drop as the initial pass
/// but in the refresh `new_views` loop; a second tick pins the churn
/// steady state — re-allocated from the pool and released again, the
/// pool neither grows (duplicates) nor drains.
#[test]
fn refresh_releases_view_ids_for_members_that_ended_before_scan() {
    let pids: Vec<_> = (0..3)
        .map(|_| {
            let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

            let pid = child.pid();
            child.close();

            pid
        })
        .collect();
    let (mut engine, _dir) = engine_over_cgroup_naming(&pids);

    // Pop-before-mint reuses the released ID within the pass, so three
    // ended members burn exactly one mint between them.
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "tick 1: each allocated-but-never-admitted ID returns to the pool"
    );
    assert_eq!(
        engine.view_table.next_view_id, 1,
        "tick 1: ended members do not advance the mint counter"
    );
    assert_eq!(
        engine.view_table.next_view_id as usize,
        engine.view_table.views.len() + engine.view_table.retired_view_ids.len(),
        "tick 1: minted IDs balance: admitted + retired"
    );

    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "tick 2: re-allocated from the pool and released again, no duplicates"
    );
    assert_eq!(
        engine.view_table.next_view_id, 1,
        "tick 2: churn steady state holds the mint counter at one"
    );
    assert_eq!(
        engine.view_table.next_view_id as usize,
        engine.view_table.views.len() + engine.view_table.retired_view_ids.len(),
        "tick 2: minted IDs balance: admitted + retired"
    );
}

/// Wait until a just-spawned `sleep` child has settled: its `exe` link has
/// switched away from this test binary (the exec landed), its image has an
/// executable mapping, and — when the image is dynamically linked — its
/// PT_INTERP loader has an executable mapping too. `/proc/<pid>/exe`
/// switches in `begin_new_exec()`, before `load_elf_binary()` maps anything,
/// so the link alone is not readiness; and the loader's rows land after the
/// image under parallel-test load, so an arm racing them sees a partial
/// child. A statically linked sleeper has no loader to wait for (image only).
fn wait_sleep_child_settled(pid: u32) {
    let this_image = std::env::current_exe().unwrap();
    // The loader once the image is known: `None` while the exec has not
    // landed, `Some(None)` for a statically linked image.
    let mut loader: Option<Option<std::path::PathBuf>> = None;
    let mut spins = 0;
    loop {
        let settled = std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|image| {
            if image == this_image {
                return false;
            }
            let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
                return false;
            };
            if loader.is_none() {
                let Ok(file) = std::fs::File::open(&image) else {
                    return false;
                };
                let Ok(meta) = file.metadata() else {
                    return false;
                };
                loader = Some(
                    read_bounded_interpreter(&file, meta.len())
                        .ok()
                        .and_then(|(path, _)| path)
                        .map(|path| std::fs::canonicalize(&path).unwrap_or(path)),
                );
            }
            sleep_child_maps_settled(
                &maps,
                &image,
                loader.as_ref().expect("resolved above").as_deref(),
            )
        });
        if settled {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        spins += 1;
        assert!(spins < 10_000, "sleep child {pid} never settled");
    }
}

/// Wait until a just-spawned `sleep` child has parked: finished dynamic
/// startup and blocked in its sleep, so its full maps shape holds still.
/// This is the strongest readiness, for census/shape consumers (engine
/// scans, maps censuses). `wait_sleep_child_settled` (image plus loader
/// rows mapped) suffices only for executable-row consumers: those rows
/// land before the loader finishes mapping the rest, and a census read
/// then is still transient. The only signal is `wchan == nanosleep`: a
/// maps-snapshot fallback could confirm a descheduled mid-startup child
/// (frozen maps look stable), so there is none — where `wchan` is
/// unusable the wait fails loudly instead of guessing. Everything is
/// gated on the exec: a pre-exec fork shows this test binary's wchan.
/// The bound counts loop spins, not wall time, so a descheduled test
/// thread cannot trip it.
fn wait_sleep_child_parked(pid: u32) {
    let this_image = std::env::current_exe().unwrap();
    let mut spins: u32 = 0;
    loop {
        if let Ok(image) = std::fs::read_link(format!("/proc/{pid}/exe"))
            && image != this_image
            && std::fs::read_to_string(format!("/proc/{pid}/wchan"))
                .is_ok_and(|wchan| wchan.contains("nanosleep"))
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        spins += 1;
        assert!(
            spins < PARKED_MAX_SPINS,
            "sleep child {pid} never parked (no nanosleep observed; restricted wchan?)"
        );
    }
}

/// A parked sleeper's full maps shape holds still: two snapshots 5 ms
/// apart are byte-identical and carry the image row. This is the live
/// half of the parked guarantee (the unit test above pins the snapshot
/// predicate); with the weaker image+loader wait the pair still differs
/// while the loader maps the rest.
#[test]
fn parked_sleep_has_a_stable_full_census() {
    let child = std::process::Command::new("sleep")
        .arg("600")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    wait_sleep_child_parked(pid);
    // The park above is the behavior under test; custody only (the
    // explicit wait stays so the helper itself is exercised).
    let _child = ParkedSleep::adopt_proven(child);
    let first = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let second = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(
        maps_snapshots_stable(&first, &second),
        "a parked sleeper's maps hold still"
    );
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert!(
        maps_have_executable_image(&second, &exe),
        "the stable maps carry the image row"
    );
}

/// A live `sleep` child whose exec has completed and whose loader is mapped.
/// Until its exec completes the child is a fork of this test binary, and a
/// scan racing that exec is not what the U-11 ticks below are about; until
/// its loader maps, an arm racing it sees a partial child.
fn spawn_execed_sleep() -> ParkedSleep {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    child
}

fn capacity_exhausted(engine: &Engine) -> bool {
    engine
        .publish.counters
        .object_skips
        .iter()
        .any(|skip| skip.reason.starts_with("capture process-view capacity"))
}

/// U-11, the `!targets_ok` exit. A candidate its target preflight refuses
/// returns before any mutation and drops every view the tick just opened,
/// and those IDs were never returned: a member held at that exit burned one
/// ID per tick until the capture's process-view capacity was exhausted and
/// the member was not scanned any more. Ticks well past the capacity now
/// recycle one ID.
#[test]
fn refresh_releases_view_ids_when_the_target_preflight_refuses() {
    let child = spawn_execed_sleep();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[child.pid()]);
    engine.turnover.max_scan_pids = 2;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::refusing_preflight();

    let ticks = 4;
    for tick in 1..=ticks {
        refresh_inventory_with(&mut engine, &mut session);
        assert!(
            engine.view_table.views.is_empty(),
            "tick {tick}: a refused candidate admits nothing"
        );
    }

    assert!(
        !capacity_exhausted(&engine),
        "ticks past the capacity never exhaust it: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.turnover.deep_scans, ticks as u64,
        "every tick opened and scanned the member"
    );
    assert_eq!(
        session.preflight_targets.borrow().len(),
        ticks,
        "every tick returned at its first preflight"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&Skipped {
            subject: "live inventory transaction".into(),
            reason:
                "candidate preflight failed; canonical identity, plan, and links were unchanged"
                    .into(),
        }),
        "the refusal exit published its gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "the one ID returns to the pool at every refusal"
    );
    assert_eq!(engine.view_table.next_view_id, 1, "no tick mints a second ID");

    child.close();
}

/// U-11, the stale-generation exit. A process admitted this tick that ends
/// before the inventory preflight reads the views makes the candidate stale:
/// the tick re-requests the pid and returns, dropping the new view. The
/// request is keyed by pid, and a later tick opens a fresh view under a fresh
/// ID, so the dropped view's ID has to come back even though its pid is
/// queued again. Every tick loses its newcomer exactly inside that preflight,
/// well past the capacity.
#[test]
fn refresh_releases_view_ids_when_a_new_generation_ends_before_admission() {
    let (mut engine, dir) = engine_over_cgroup_naming(&[]);
    engine.turnover.max_scan_pids = 2;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::default();

    let ticks = 4;
    let mut lost = Vec::new();
    for tick in 1..=ticks {
        // The preflight kills and reaps this child; the test never waits on it.
        let _pid_guard = spawn_execed_sleep();
        let pid = _pid_guard.pid();
        std::fs::write(dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
        session.lose_generations_at_preflight([Some(pid)]);
        refresh_inventory_with(&mut engine, &mut session);
        assert!(
            engine.view_table.views.is_empty(),
            "tick {tick}: a generation lost before admission is not admitted"
        );
        lost.push(pid);
    }

    assert!(
        !capacity_exhausted(&engine),
        "ticks past the capacity never exhaust it: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.turnover.deep_scans, ticks as u64,
        "every tick opened and scanned its newcomer"
    );
    assert_eq!(
        session.preflight_targets.borrow().len(),
        ticks,
        "every tick returned at its first preflight"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&Skipped {
            subject: "live inventory generation".into(),
            reason: "an exact retained or newly opened process generation changed during inventory preflight"
                .into(),
        }),
        "the stale exit published its loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        lost.iter()
            .all(|pid| engine.refresh_queue.contains_key(pid)),
        "every lost newcomer's pid is queued again: {:?}",
        engine.refresh_queue
    );
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "the dropped view's ID returns although its pid is queued again"
    );
    assert_eq!(engine.view_table.next_view_id, 1, "no tick mints a second ID");
}

/// U-11, the post-retirement preflight exits. A candidate that passed its
/// first preflight is checked again after conservative retirements, and both
/// the refusal and the stale-generation return there dropped the tick's new
/// views without their IDs. Tick 1 refuses the second preflight; tick 2
/// loses the newcomer inside it.
#[test]
fn refresh_releases_view_ids_at_the_post_retirement_preflight_exits() {
    // Tick 2's preflight kills and reaps this child; the test never waits on it.
    let _pid_guard = spawn_execed_sleep();
    let pid = _pid_guard.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::default();

    session.refuse_preflights([false, true]);
    refresh_inventory_with(&mut engine, &mut session);
    assert!(engine.view_table.views.is_empty(), "tick 1: nothing is admitted");
    assert_eq!(
        session.preflight_targets.borrow().len(),
        2,
        "tick 1 returned at its second preflight"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&Skipped {
            subject: "live inventory transaction".into(),
            reason: "post-retirement candidate preflight failed; conservative retirements were committed and additions were blocked"
                .into(),
        }),
        "tick 1: the post-retirement refusal published its gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "tick 1: the refused newcomer's ID returns to the pool"
    );
    assert_eq!(engine.view_table.next_view_id, 1, "tick 1: one ID was minted");

    session.lose_generations_at_preflight([None, Some(pid)]);
    refresh_inventory_with(&mut engine, &mut session);
    assert!(engine.view_table.views.is_empty(), "tick 2: nothing is admitted");
    assert_eq!(
        session.preflight_targets.borrow().len(),
        4,
        "tick 2 returned at its second preflight"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&Skipped {
            subject: "live inventory generation".into(),
            reason: "an exact retained or newly opened process generation changed during post-retirement preflight"
                .into(),
        }),
        "tick 2: the post-retirement stale exit published its loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "tick 2: the lost newcomer's pid is queued again"
    );
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "tick 2: the lost newcomer's ID returns to the pool"
    );
    assert_eq!(engine.view_table.next_view_id, 1, "tick 2: no second ID was minted");
}

/// U-11: a view the tick never admitted returns its ID only when nothing
/// still names it: a committed module, a pin claim, or a retirement intent
/// (a record pass that fails after `queue_apply_outcome` can leave one
/// behind; U-07 stopped a conservative retirement from committing the
/// modules and claims of a newcomer it does not retain). A later generation
/// reusing such an ID would inherit the old one's modules, claims, or
/// retirement. Each leftover here is named by exactly one of those, and only
/// the unnamed one is released.
#[test]
fn unadmitted_view_ids_stay_allocated_while_engine_state_names_them() {
    let (mut engine, module, _, _) = engine_with_overlay(7);
    let claimed = module.view;
    let listed = ProcessViewId(claimed.0 + 1);
    let intended = ProcessViewId(claimed.0 + 2);
    let free = ProcessViewId(claimed.0 + 3);
    // The committed module moves to `listed`; its pin claims stay on `claimed`.
    engine.publish.modules[0].scanned.view = listed;
    engine
        .retire.retirement_intents
        .insert(intended, RetirementCause::GenerationLost);
    engine.view_table.next_view_id = free.0 + 1;
    assert!(engine.publish.pinned.view_claims(claimed).is_some());
    assert!(engine.publish.pinned.view_claims(listed).is_none());

    let pid = std::process::id();
    let leftovers = [claimed, listed, intended, free]
        .into_iter()
        .map(|id| {
            (
                ProcessView::open(id, pid).unwrap(),
                Vec::new(),
                PinnedObjects::empty(),
            )
        })
        .collect();
    engine.release_unadmitted_views(leftovers);

    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![free.0],
        "only the ID nothing names returns to the pool"
    );

    // G2: the leftover intent settles once record processing finds no
    // retained view under it, and the ID it held returns to the pool
    // instead of leaking one per such event toward the ceiling. A
    // subsequent allocation reuses it.
    let mut session = ScriptedSession::default();
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    engine
        .process_discovery_records(
            &mut session,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut *collect,
            &mut PauseClosure::new(true),
        )
        .expect("retirement settlement drains without records");
    assert!(
        !engine.retire.retirement_intents.contains_key(&intended),
        "settlement drains the leftover intent"
    );
    assert!(
        engine.view_table.retired_view_ids.contains(&intended.0),
        "the settled ID returns to the pool: {:?}",
        engine.view_table.retired_view_ids
    );
    assert_eq!(
        engine.allocate_view_id().unwrap(),
        intended,
        "a subsequent allocation reuses the settled ID"
    );
}

/// U-07 fixture: a cgroup-scope engine whose membership is exactly what the
/// test writes to `cgroup.procs`, so no process outside the test is ever in
/// scope. The providers are the module hints, and the tick quantum is lifted
/// so wall time never defers an admission.
fn u07_engine(members: &[u32], providers: &[PathBuf]) -> (Engine, tempfile::TempDir) {
    let (mut engine, scope) = engine_over_cgroup_naming(members);
    engine.inputs.module_hints = providers.to_vec();
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    (engine, scope)
}

fn u07_name_members(scope: &Path, members: &[u32]) {
    let listing: String = members.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(scope.join("cgroup.procs"), listing).expect("rewrite cgroup.procs");
}

/// One inventory tick that hands the tick's additions frame to the caller.
fn u07_tick(engine: &mut Engine, session: &mut ScriptedSession, additions: &mut bool) {
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            session,
            additions,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("an inventory refresh over a cgroup scope");
}

/// The plan's slots on the provider with this file name, as (active,
/// inactive) slot indices.
fn u07_provider_slots(engine: &Engine, provider: &str) -> (Vec<u32>, Vec<u32>) {
    engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| slot.object_path.ends_with(provider))
        .map(|slot| slot.index)
        .partition(|index| engine.publish.plan.is_active(*index))
}

/// U-07. A foreign member that ends is an ordinary retirement, and the
/// conservative replay that retires it only removes. That replay used to
/// close the whole tick's additions frame, so a newcomer admitted in the same
/// tick was published with every slot deactivated, never attached and never
/// armed. As a known view it was never retried afterwards. Here the foreign
/// member's retirement and the newcomer's admission share one tick, and the
/// newcomer must leave that tick attached and armed.
#[test]
fn a_foreign_exit_retired_in_the_same_tick_does_not_strand_a_newcomer() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "u07-newcomer");
    let driver = system_scope_build_driver(dir.path());
    let foreign = spawn_execed_sleep();
    let (mut engine, scope) = u07_engine(&[foreign.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    let foreign_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == foreign.pid())
        .map(ProcessView::id)
        .expect("tick 1 admits the foreign member");

    // Between the ticks the foreign member ends and leaves the scope, and the
    // newcomer joins it: tick 2 retires the one and admits the other.
    foreign.close();

    let newcomer = system_scope_spawn_loaded(&driver, &provider);
    u07_name_members(scope.path(), &[newcomer.pid()]);
    let attached_before = session.attached_slots.len();
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);

    assert!(
        engine.view_table.views.iter().all(|view| view.id() != foreign_view),
        "tick 2 retires the ended foreign member"
    );
    let newcomer_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == newcomer.pid())
        .map(ProcessView::id)
        .expect("tick 2 admits the fully verified newcomer");
    let (active, inactive) = u07_provider_slots(&engine, "u07-newcomer.so");
    let attached = &session.attached_slots[attached_before..];
    assert!(
        !active.is_empty() && inactive.is_empty(),
        "the newcomer was published without its links: active {active:?}, inactive {inactive:?}, attach calls {attached:?}"
    );
    assert_eq!(
        attached.iter().sum::<usize>(),
        active.len(),
        "the same tick attaches exactly the newcomer's slots"
    );
    assert!(
        !engine
            .loader_registry
            .ids_for_view(newcomer_view)
            .is_empty(),
        "the same tick arms the newcomer's loader"
    );
    assert!(
        additions,
        "retiring an ended member leaves the tick open for additions"
    );
}

/// U-07. The conservative replay never attaches: that is a property of its
/// own candidate, not of the tick, so a clean replay leaves the tick's
/// additions frame open. Ownership uncertainty still closes it: a replay
/// whose detach fails blocks additions for the rest of the tick, exactly as
/// its PARTIAL reason says.
#[test]
fn a_conservative_replay_closes_the_tick_only_on_ownership_uncertainty() {
    for detach_fails in [false, true] {
        let (child, mut engine, _) = engine_with_one_accepted_provider();
        let slots = engine.publish.plan.slots.len();
        assert_eq!(slots, 1, "the retired view owns one attached slot");
        engine.retire.pending_retirements.insert(engine.view_table.views[0].id());
        let mut session = ScriptedSession::default();
        session.fail_slot_detaches([detach_fails]);
        let mut additions = true;
        let mut pending = PendingViewRetirements::new();

        let outcome =
            engine.replay_pending_conservative(&mut session, &mut additions, &mut pending);

        assert!(
            !outcome.refused(),
            "detach failed: {detach_fails}; the replay applied"
        );
        assert!(
            engine.retire.pending_retirements.is_empty(),
            "detach failed: {detach_fails}; the replay consumed its retirement"
        );
        assert_eq!(
            session.detached_slots.first(),
            Some(&slots),
            "detach failed: {detach_fails}; the replay detached the retired view's slots"
        );
        assert!(
            session.attached_slots.is_empty(),
            "detach failed: {detach_fails}; a conservative replay attaches nothing"
        );
        assert_eq!(
            additions, !detach_fails,
            "detach failed: {detach_fails}; only ownership uncertainty closes the tick"
        );
        let blocked = Skipped {
            subject: "live discovery detach".into(),
            reason:
                "a one-shot detach failed; additions and replacements were blocked for this cycle"
                    .into(),
        };
        assert_eq!(
            engine.publish.counters.object_skips.contains(&blocked),
            detach_fails,
            "detach failed: {detach_fails}; {:?}",
            engine.publish.counters.object_skips
        );
        child.close();
    }
}

/// PD-T3-1. A replay's detach can fail before any link mutation (a group
/// rebuild whose program fd cannot be resolved): nothing joins the session's
/// detach failures, but the apply still blocked additions and says so. The
/// replay reads that from the apply's own outcome, so the tick closes
/// exactly as its PARTIAL reason says.
#[test]
fn a_conservative_replay_whose_detach_fails_before_mutation_closes_the_tick() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    engine.retire.pending_retirements.insert(engine.view_table.views[0].id());
    let mut session = ScriptedSession::default();
    session.fail_slot_detaches_before_mutation([true]);
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();

    let outcome = engine.replay_pending_conservative(&mut session, &mut additions, &mut pending);

    assert!(!outcome.refused(), "the replay applied");
    assert!(
        session.detach_failures().is_empty(),
        "the scripted failure recorded no detach failure"
    );
    let blocked = Skipped {
        subject: "live discovery detach".into(),
        reason: "a one-shot detach failed; additions and replacements were blocked for this cycle"
            .into(),
    };
    assert!(
        engine.publish.counters.object_skips.contains(&blocked),
        "{:?}",
        engine.publish.counters.object_skips
    );
    assert!(!additions, "the failed detach closes the tick");
    child.close();
}

/// U-07. A tick whose additions are already closed (by its caller or by an
/// earlier failure in the batch) cannot attach a newcomer, so it must not
/// publish one: no view, module, pin claim or active slot of the newcomer is
/// committed, its view ID returns to the pool, and its pid is requested
/// again. The next open tick then admits it whole.
#[test]
fn a_closed_tick_leaves_a_newcomer_unpublished_and_requested() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "u07-closed");
    let driver = system_scope_build_driver(dir.path());
    let newcomer = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _scope) = u07_engine(&[newcomer.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();

    let mut additions = false;
    u07_tick(&mut engine, &mut session, &mut additions);
    assert!(
        engine.view_table.views.is_empty(),
        "a closed tick publishes no newcomer: {:?}",
        engine
            .view_table.views
            .iter()
            .map(|view| (view.id(), view.pid()))
            .collect::<Vec<_>>()
    );
    assert!(
        engine.publish.modules.is_empty(),
        "a closed tick commits no newcomer module: {:?}",
        engine
            .publish.modules
            .iter()
            .map(|module| (module.scanned.view, &module.scanned.path))
            .collect::<Vec<_>>()
    );
    assert!(
        engine.publish.pinned.view_claims(ProcessViewId(0)).is_none(),
        "a closed tick commits no newcomer pin claim"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-closed.so");
    assert!(active.is_empty(), "no newcomer slot is active: {active:?}");
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .all(|module| !module.path.ends_with("u07-closed.so")),
        "the plan names no newcomer provider"
    );
    assert!(
        session.attached_slots.is_empty(),
        "a closed tick attaches nothing"
    );
    assert_eq!(
        engine.view_table.retired_view_ids,
        vec![0],
        "the unpublished newcomer's view ID returns to the pool"
    );
    assert!(
        engine.refresh_queue.contains_key(&newcomer.pid()),
        "the unpublished newcomer is requested again"
    );

    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == newcomer.pid())
        .map(ProcessView::id)
        .expect("the next open tick admits the newcomer");
    let (active, inactive) = u07_provider_slots(&engine, "u07-closed.so");
    assert!(
        !active.is_empty(),
        "the next open tick activates the newcomer's slots: inactive {inactive:?}"
    );
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        active.len(),
        "the next open tick attaches exactly the newcomer's slots"
    );
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the next open tick arms the newcomer's loader"
    );
    assert!(
        !engine.refresh_queue.contains_key(&newcomer.pid()),
        "the admission consumes the retry request"
    );
}

fn has_additions_blocked_mark(engine: &Engine) -> bool {
    engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live inventory transaction"
            && skip.reason
                == "additions were blocked; newly observed process generations were left unpublished for a later tick"
    })
}

/// Item 6, live shape: a live closed tick — additions blocked by an
/// earlier failure in the batch, mutation still allowed — that admits a
/// provider-free newcomer must not mark `additions were blocked`. The
/// newcomer was checked (its scan found no modules), so no attach or
/// publish work is undone; the loss class must not claim otherwise. The
/// retry request is still retained for a later tick. (The stopped-session
/// shape, where no later tick can admit the newcomer, is covered by the
/// stopped-tick tests below.)
#[test]
fn closed_tick_with_provider_free_newcomer_marks_no_additions_blocked() {
    let sleep = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("a provider-free newcomer"),
    );
    wait_sleep_child_parked(sleep.pid());
    let (mut engine, _cgroup) = u07_engine(&[sleep.pid()], &[]);
    let mut session = ScriptedSession::default();
    let mut additions = false;
    u07_tick(&mut engine, &mut session, &mut additions);
    assert!(
        !has_additions_blocked_mark(&engine),
        "a checked-clean newcomer must not mark additions-blocked: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&sleep.pid()),
        "the unpublished newcomer is still requested again"
    );
}

/// Negative control for the above (live closed tick): a tick that admits
/// a PROVIDER newcomer still marks `additions were blocked` — its targets
/// never attached, which is real undone work.
#[test]
fn closed_tick_with_provider_newcomer_still_marks_additions_blocked() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "u07-closed-mark");
    let driver = system_scope_build_driver(dir.path());
    let child = system_scope_spawn_loaded(&driver, &provider);
    let (mut engine, _cgroup) = u07_engine(&[child.pid()], &[provider]);
    let mut session = ScriptedSession::default();
    let mut additions = false;
    u07_tick(&mut engine, &mut session, &mut additions);
    assert!(
        has_additions_blocked_mark(&engine),
        "a provider newcomer left unpublished must still mark additions-blocked: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&child.pid()),
        "the unpublished newcomer is still requested again"
    );
}

fn has_stop_time_newcomer_mark(engine: &Engine) -> bool {
    engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live inventory transaction"
            && skip.reason
                == "a new process mapped a provider after the capture began stopping; its calls were not observed"
    })
}

/// The terminal drain's session shape: link mutation stopped (the stop
/// gate closed), built on a retained view exactly like the continuity
/// tests do. Asserts the seam so a silent harness change fails loudly
/// instead of running the live shape under a stopped name.
fn stopped_session_for(engine: &Engine) -> ScriptedSession {
    let anchor = engine
        .view_table.views
        .first()
        .expect("a retained view to anchor the stopped session");
    let mut continuity = crate::attach::PidSessionFixture::new(anchor);
    continuity.stop_word = p11scope_ebpf_common::STOP_GATE_STOP;
    let mut session = ScriptedSession::default();
    session.pid_continuity = Some(std::cell::RefCell::new(continuity));
    assert!(
        session.mutation_stopped(),
        "the fixture must model a stopping capture"
    );
    session
}

/// Item 6, stop-time shape: the terminal drain runs after the stop gate
/// closed, so `mutation_stopped()` is true and `apply_candidate` refuses
/// every candidate — but the tick still admits and scans newcomers first.
/// A scanned newcomer that mapped a provider and is then dropped
/// unpublished must leave a named gap: its calls were not observed.
#[test]
fn stopped_tick_with_provider_newcomer_marks_unobserved_calls() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "stop-newcomer");
    let driver = system_scope_build_driver(dir.path());
    let anchor = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("an anchor member"),
    );
    wait_sleep_child_parked(anchor.pid());
    let (mut engine, scope) = u07_engine(&[anchor.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == anchor.pid()),
        "tick 1 admits the anchor"
    );

    // The capture begins stopping then a provider newcomer arrives before
    // the stopped tick runs: the terminal drain's newcomer shape.
    let mut stopped = stopped_session_for(&engine);
    let newcomer = system_scope_spawn_loaded(&driver, &provider);
    u07_name_members(scope.path(), &[anchor.pid(), newcomer.pid()]);
    let mut additions = true;
    u07_tick(&mut engine, &mut stopped, &mut additions);
    assert!(!additions, "the stopped tick closes additions");
    assert!(
        engine.view_table.views.iter().all(|view| view.pid() != newcomer.pid()),
        "the stopped tick publishes no newcomer"
    );
    assert!(
        has_stop_time_newcomer_mark(&engine),
        "a provider newcomer dropped at stop must mark unobserved calls: {:?}",
        engine.publish.counters.object_skips
    );
}
