
/// F1: a process that exits after its poll is queued but before its rescan
/// runs leaves no pending poll behind. The retiring view is forgotten at
/// settle time and nothing is published for it; the survivor's fruitless
/// rescan settles the same round with nothing published either.
#[test]
fn a_polled_process_that_exits_before_its_rescan_leaves_no_pending_poll() {
    let mut sleeps = e06_spawn_sleeps(2);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 2);
    // The admission owes each newcomer one prompt re-verify; a tick
    // services it, so the queue is empty for the polls below.
    refresh_inventory_once(&mut engine);

    engine.queue_polling_rescans(&pids);
    assert_eq!(engine.turnover.polled_pids.len(), 2, "both views poll");

    let victim = sleeps
        .iter()
        .position(|sleep| sleep.pid() == pids[0])
        .expect("the victim is one of the sleeps");
    sleeps[victim].reap().expect("the victim exits");
    refresh_inventory_once(&mut engine);

    let mut kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    kept.sort_unstable();
    assert_eq!(kept, vec![pids[1]], "the exited view retires");
    assert!(
        engine.turnover.polled_pids.is_empty(),
        "the exited view's poll is forgotten: {:?}",
        engine.turnover.polled_pids
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "no refresh outlives its view or its rescan: {:?}",
        engine.refresh_queue
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "no gained provider, no POLLED_PROVIDER_LOSS: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Lane-A: optional polls wait while the enumeration holds an unserved
/// event-driven newcomer (pending refresh, no view yet) — queued polls
/// would only consume the capacity pressure is trying to free — and resume
/// once every enumerated pending pid has a view. Twins: without the
/// newcomer both views poll, and with only unenumerated EXEC backlog polls
/// proceed fairly (see the neighboring optional-polling tests).
#[test]
fn optional_polling_waits_while_enumerated_newcomers_are_unserved() {
    let sleeps = e06_spawn_sleeps(3);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids[..2]);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 2);
    let newcomer = pids[2];
    // The admission owes each newcomer one prompt re-verify; a tick
    // services it, so only the unserved newcomer below holds the polls.
    refresh_inventory_once(&mut engine);
    assert!(engine.request_refresh_consumed(newcomer, Some(1_000)));

    engine.queue_polling_rescans(&pids);
    assert!(
        engine.turnover.polled_pids.is_empty(),
        "polls wait for the unserved newcomer"
    );
    assert_eq!(engine.turnover.polling_rescans_queued, 0);

    engine.refresh_queue.remove_for_test(&newcomer);
    engine.queue_polling_rescans(&pids);
    assert_eq!(
        engine.turnover.polled_pids.len(),
        2,
        "polls resume once newcomers are served"
    );
}

/// F1: a polled view cannot be evicted before its rescan — the queued
/// refresh makes it unevictable — so exploratory eviction can never strand
/// (or orphan) a pending poll. The poll survives the eviction attempt and
/// still settles normally.
#[test]
fn a_polled_view_is_not_evictable_before_its_rescan() {
    let sleeps = e06_spawn_sleeps(2);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 2);
    // The admission owes each newcomer one prompt re-verify; a tick
    // services it, so the queue is empty for the polls below.
    refresh_inventory_once(&mut engine);

    engine.queue_polling_rescans(&pids);
    assert_eq!(engine.turnover.polled_pids.len(), 2, "both views poll");

    let victim = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == pids[0])
        .expect("the victim is retained")
        .id();
    assert!(
        !engine.exploratory_evictable(victim),
        "a queued poll protects its view from eviction"
    );
    engine.evict_exploratory_views(&BTreeSet::from([victim]));
    assert_eq!(
        engine.view_table.views.len(),
        2,
        "the eviction attempt displaces nothing"
    );
    assert!(
        engine.turnover.polled_pids.contains(&pids[0]),
        "the protected poll stays pending for its rescan"
    );
}

/// Package C: the full dirty lifecycle. A retained view upgraded by polling
/// (dirty, owned, armed) then unloads its provider: the next polling rescan
/// replaces its modules with verified emptiness (replace-always), retires
/// its loader context, and drops its slots — but the dirty history pins the
/// ID forever, so rotation cycles newcomers around it without ever evicting
/// it into its own old runtime-table evidence.
#[test]
fn unloaded_provider_view_stays_pinned_by_dirty_history() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "unload-lazy");
    let mut loader = LazyLoader::spawn(dir.path(), &provider);
    let loader_pid = loader.pid();
    let sleeps = e06_spawn_sleeps(1);
    let sleep_a = sleeps[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[loader_pid, sleep_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    let loader_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == loader_pid)
        .unwrap()
        .id();

    // Phase 1: gain the provider through the polling upgrade.
    loader.send(b'L');
    loader.wait_for(b"P11SCOPE_LAZY loaded\n");
    for _ in 1..=8 {
        refresh_inventory_once(&mut engine);
    }
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.ends_with("unload-lazy.so")),
        "phase 1 upgrades the loader view"
    );
    assert!(engine.turnover.exploratory_dirty.contains(&loader_view));
    assert!(
        !engine.loader_registry.ids_for_view(loader_view).is_empty(),
        "phase 1 arms the upgraded view"
    );
    assert_eq!(engine.loader.loader_arms, 1, "exactly one arm attempt so far");

    // Phase 2: unload it. Owned views rely on event-driven refresh (in
    // production the armed loader context fires; here the request models
    // that event, since polling deliberately covers only exploratory views
    // and can therefore only add coverage, never flap owned modules).
    loader.send(b'U');
    loader.wait_for(b"P11SCOPE_LAZY unloaded\n");
    engine.request_refresh(loader_pid, None);
    for _ in 1..=8 {
        refresh_inventory_once(&mut engine);
    }
    assert!(
        (engine.publish.modules.iter())
            .all(|module| module.scanned.is_read_from_file()),
        "phase 2 replaces the modules with the staged file alone"
    );
    assert!(
        engine.turnover.exploratory_dirty.contains(&loader_view),
        "dirty history survives the unload"
    );
    assert!(
        !engine.exploratory_evictable(loader_view),
        "the emptied dirty view never rotates"
    );
    let unloaded_contexts = engine.loader_registry.ids_for_view(loader_view);
    assert!(
        unloaded_contexts
            .iter()
            .all(|id| engine.loader_registry.is_tombstoned(*id)),
        "no live loader context remains after the unload"
    );
    assert_eq!(
        engine.loader.loader_arms, 1,
        "the emptied view never re-arms: the ownership gate holds"
    );

    // Phase 3: newcomers cycle around the pinned view for twelve frames.
    let newcomers = e06_spawn_sleeps(2);
    let sleep_b = newcomers[0].pid();
    let sleep_c = newcomers[1].pid();
    e06_write_listing(scope_dir.path(), &[loader_pid, sleep_a, sleep_b, sleep_c]);
    let evictions_before = engine.turnover.exploratory_evictions;
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    for frame in 1..=12 {
        refresh_inventory_once(&mut engine);
        let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
        assert!(
            kept.contains(&loader_pid),
            "frame {frame}: the pinned view is always retained: {kept:?}"
        );
        seen.extend(kept);
    }
    assert!(
        engine.turnover.exploratory_evictions > evictions_before,
        "rotation cycled the sleep slot around the pinned view"
    );
    assert!(
        seen.contains(&sleep_b) && seen.contains(&sleep_c),
        "both newcomers were covered around the pinned view: {seen:?}"
    );
    assert!(
        engine.turnover.exploratory_dirty.contains(&loader_view),
        "still pinned at the end"
    );
}

/// Package C fixture variant with distinct bytes but the identical driven
/// surface: `-O2` codegen instead of the default flags, same
/// `MATRIX_INTERFACES=0` (a nonzero interface count is undrivable — the
/// matrix reports 13, which matches no driver expectation — so byte
/// variance, not surface variance, distinguishes the build).
fn system_scope_build_fixture_variant(dir: &Path, name: &str) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/discover/tests/fixture/version_matrix.c");
    let library = dir.join(format!("{name}.so"));
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-O2", "-DMATRIX_INTERFACES=0", "-o"])
            .arg(&library)
            .arg(source)
            .status()
            .unwrap()
            .success()
    );
    library
}

/// Package C: rotation evicts at most the per-pass bound however many
/// newcomers wait, and still converges — three unknowns behind a bound of
/// one drain over three sweeps while no single reconcile evicts twice.
#[test]
fn exploratory_rotation_respects_per_pass_eviction_bound() {
    let sleeps = e06_spawn_sleeps(3);
    let sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], Some(3));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // Pin the wall tick quantum: the eviction pins below measure rotation
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 3);
    engine.scheduler.set_max_evictions_for_test(1);

    let newcomers = e06_spawn_sleeps(3);
    let fresh: Vec<u32> = newcomers.iter().map(|guard| guard.pid()).collect();
    let mut pids = sleep_pids.clone();
    pids.extend(fresh.iter().copied());
    e06_write_listing(scope_dir.path(), &pids);

    let mut seen: BTreeSet<u32> = BTreeSet::new();
    for _ in 1..=16 {
        let evictions_before = engine.turnover.exploratory_evictions;
        refresh_inventory_once(&mut engine);
        assert!(
            engine.turnover.exploratory_evictions - evictions_before <= 1,
            "no tick evicts past the bound of one"
        );
        assert_eq!(engine.view_table.views.len(), 3, "the cap binds throughout");
        seen.extend(engine.view_table.views.iter().map(|view| view.pid()));
    }
    for pid in &fresh {
        assert!(
            seen.contains(pid),
            "newcomer {pid} is covered within three sweeps: {seen:?}"
        );
    }
}

/// Package C: same-rarity rotation covers every pid within a finite bound —
/// six identical sleeps behind a cap of two, no providers anywhere. The
/// fairness tier keeps cooled evictees behind never-scanned pids, so each
/// sweep admits forward and the whole set is covered within six sweeps
/// (one representative per sweep for a single group).
#[test]
fn rotation_covers_every_pid_within_a_finite_bound() {
    let sleeps = e06_spawn_sleeps(6);
    let mut pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    pids.sort_unstable();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut seen: BTreeSet<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    for _ in 1..=24 {
        refresh_inventory_once(&mut engine);
        assert_eq!(engine.view_table.views.len(), 2, "the cap binds throughout");
        seen.extend(engine.view_table.views.iter().map(|view| view.pid()));
    }
    for pid in &pids {
        assert!(
            seen.contains(pid),
            "pid {pid} is covered within six sweeps: {seen:?}"
        );
    }
    assert!(
        engine.turnover.exploratory_evictions >= 4,
        "rotation walked the whole set: {}",
        engine.turnover.exploratory_evictions
    );
}

/// Package C, E05 at 256 and above the cap: 251 sleeps plus five provider
/// children (two sharing file A, one with B = A's equal bytes on a distinct
/// inode, one with C = distinct bytes on a distinct inode, one multi child
/// mapping A and C together) discover at the cap — every member
/// deep-scanned exactly once, the three physical providers distinct, each
/// shared file pinned once across all its generations. Then nine more
/// members (eight sleeps, one unique provider D) push past the cap:
/// rotation reaches D within the slice-coverage bound while the owned
/// providers never drop.
#[test]
fn e05_cross_module_admission_at_256_and_above_cap() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider_a = system_scope_build_fixture(dir.path(), "scale-a");
    let provider_b = dir.path().join("scale-b.so");
    std::fs::copy(&provider_a, &provider_b).expect("an equal-bytes copy");
    let provider_c = system_scope_build_fixture_variant(dir.path(), "scale-c");
    let provider_d = system_scope_build_fixture(dir.path(), "scale-d");
    let driver = system_scope_build_driver(dir.path());
    let hints = vec![
        provider_a.clone(),
        provider_b.clone(),
        provider_c.clone(),
        provider_d.clone(),
    ];

    let mut provider_children: Vec<SystemScopeChildGuard> = [
        provider_a.clone(),
        provider_a.clone(),
        provider_b.clone(),
        provider_c.clone(),
    ]
    .into_iter()
    .map(|provider| system_scope_spawn_loaded(&driver, &provider))
    .collect();
    provider_children.push(system_scope_spawn_loaded_multi(
        &driver,
        &[provider_a.clone(), provider_c.clone()],
    ));
    let guards = e06_spawn_sleeps(251);
    let mut pids: Vec<u32> = provider_children.iter().map(|guard| guard.pid()).collect();
    pids.extend(guards.iter().map(|guard| guard.pid()));
    assert_eq!(pids.len(), 256);
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    // Explicit 256: this twin pins above-cap rotation arithmetic, not the
    // production default (1024 since the 1k guard round).
    let args = e06_cgroup_args(scope_dir.path(), hints, Some(256));

    let mut engine = Engine::discover(&args, &scope, None).expect("the at-cap capture succeeds");
    // Deterministic paging: the wall-time quanta are covered by their own
    // tests, so pin them here — the five-sweep bound below measures
    // rotation/paging arithmetic, not scheduler wall time under parallel
    // load (a quantum-cut slice or deferred admission scan otherwise slips
    // late-pid coverage a sweep with correct explicit evidence).
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(
        engine.view_table.views.len(),
        256,
        "every member is admitted at the cap"
    );
    assert_eq!(
        engine.turnover.deep_scans, 256,
        "every member is deep-scanned exactly once"
    );
    assert_eq!(engine.loader.loader_arms, 0, "discovery alone arms nothing");
    let mut objects = BTreeMap::new();
    for name in ["scale-a.so", "scale-b.so", "scale-c.so"] {
        let modules: Vec<_> = engine
            .publish.modules
            .iter()
            .filter(|module| module.scanned.path.ends_with(name))
            .collect();
        // A: two single children plus the multi child; C: one single plus
        // the multi child; B: its one copy child.
        let expected = if name == "scale-a.so" {
            3
        } else if name == "scale-c.so" {
            2
        } else {
            1
        };
        assert_eq!(
            modules.len(),
            expected,
            "{name}: one scanned module per mapping generation"
        );
        let object = modules[0].object;
        assert!(
            modules.iter().all(|module| module.object == object),
            "{name}: its generations share one pin"
        );
        objects.insert(name, object);
        assert!(
            !system_scope_slots_for(&engine, name).is_empty(),
            "{name} admits attachable slots"
        );
    }
    assert_ne!(
        objects["scale-a.so"], objects["scale-b.so"],
        "equal bytes on distinct inodes are distinct providers, never merged"
    );
    assert_ne!(
        objects["scale-a.so"], objects["scale-c.so"],
        "distinct bytes on distinct inodes are distinct providers"
    );
    assert_ne!(
        objects["scale-b.so"], objects["scale-c.so"],
        "the copy and the variant are distinct from each other"
    );

    // Above the cap: eight more sleeps and one unique provider. D has the
    // highest pid, so slice paging covers it no later than the fifth sweep.
    let extra_sleeps = e06_spawn_sleeps(8);
    let child_d = system_scope_spawn_loaded(&driver, &provider_d);
    pids.extend(extra_sleeps.iter().map(|guard| guard.pid()));
    pids.push(child_d.pid());
    assert_eq!(pids.len(), 265);
    e06_write_listing(scope_dir.path(), &pids);

    let mut first_seen = None;
    for frame in 1..=24 {
        refresh_inventory_once(&mut engine);
        assert_eq!(engine.view_table.views.len(), 256, "frame {frame}: the cap binds");
        if first_seen.is_none()
            && engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with("scale-d.so"))
        {
            first_seen = Some(frame);
        }
    }
    let first_seen = first_seen.expect("rotation reaches D above the cap");
    assert!(
        first_seen <= 20,
        "slice paging covers D within five sweeps: frame {first_seen}"
    );
    assert!(
        !system_scope_slots_for(&engine, "scale-d.so").is_empty(),
        "D admits attachable slots"
    );
    for name in ["scale-a.so", "scale-b.so", "scale-c.so"] {
        assert!(
            engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with(name)),
            "{name} survives above-cap rotation"
        );
    }
    assert!(
        engine.turnover.exploratory_evictions > 0,
        "rotation evicted to make room"
    );
    assert!(
        engine.turnover.deep_scans > 256,
        "rotation deep-scanned past discovery"
    );
    drop(provider_children);
    drop(child_d);
    drop(guards);
    drop(extra_sleeps);
}

/// Package C, E06 plus E14 at scale: 256 provider-free views at the cap, a
/// unique provider arriving later, then lifecycle churn (ten exits, ten
/// replacements with a second provider). Rotation reaches each provider
/// within the slice-coverage bound; exits settle within one reconcile;
/// reused view IDs always map to live generations with their providers
/// intact.
#[test]
fn e06_e14_rotation_and_lifecycle_recovery_at_scale() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider_e = system_scope_build_fixture(dir.path(), "scale-e");
    let provider_f = system_scope_build_fixture_variant(dir.path(), "scale-f");
    let driver = system_scope_build_driver(dir.path());
    let hints = vec![provider_e.clone(), provider_f.clone()];

    let mut guards = e06_spawn_sleeps(256);
    let mut pids: Vec<u32> = guards.iter().map(|guard| guard.pid()).collect();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    // Explicit 256: this twin pins above-cap rotation arithmetic, not the
    // production default (1024 since the 1k guard round).
    let args = e06_cgroup_args(scope_dir.path(), hints, Some(256));

    let mut engine = Engine::discover(&args, &scope, None).expect("the at-cap capture succeeds");
    // Deterministic paging (same confound as the E05 scale twin): the
    // wall-time quanta are covered by their own tests, so pin them — the
    // five-sweep bound measures rotation/paging arithmetic, not scheduler
    // wall time under parallel load.
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 256);

    // E06 at scale: the unique provider has the highest pid, so slice
    // paging covers it no later than the fifth sweep.
    let child_e = system_scope_spawn_loaded(&driver, &provider_e);
    pids.push(child_e.pid());
    e06_write_listing(scope_dir.path(), &pids);
    let mut first_seen = None;
    for frame in 1..=24 {
        refresh_inventory_once(&mut engine);
        assert_eq!(engine.view_table.views.len(), 256, "frame {frame}: the cap binds");
        if first_seen.is_none()
            && engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with("scale-e.so"))
        {
            first_seen = Some(frame);
        }
    }
    let first_seen = first_seen.expect("rotation reaches E at scale");
    assert!(
        first_seen <= 20,
        "slice paging covers E within five sweeps: frame {first_seen}"
    );

    // E14 at scale: ten exits plus ten replacements (one with provider F).
    // Back at 256 enumerated the capture is under-cap again, so departures
    // are authoritative immediately and F admits on the first tick.
    let dead: Vec<u32> = guards.drain(0..10).map(|guard| guard.pid()).collect();
    let replacements = e06_spawn_sleeps(9);
    let child_f = system_scope_spawn_loaded(&driver, &provider_f);
    pids.retain(|pid| !dead.contains(pid));
    pids.extend(replacements.iter().map(|guard| guard.pid()));
    pids.push(child_f.pid());
    e06_write_listing(scope_dir.path(), &pids);
    let mut f_seen = None;
    for frame in 1..=24 {
        refresh_inventory_once(&mut engine);
        let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
        if frame >= 4 {
            for pid in &dead {
                assert!(
                    !kept.contains(pid),
                    "frame {frame}: exited pid {pid} settled"
                );
            }
        }
        if f_seen.is_none()
            && engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with("scale-f.so"))
        {
            f_seen = Some(frame);
        }
    }
    let live: BTreeSet<u32> = pids.iter().copied().collect();
    for view in &engine.view_table.views {
        assert!(
            live.contains(&view.pid()),
            "every retained view maps a live generation: {}",
            view.pid()
        );
        assert!(view.still_the_same(), "no stale generation is retained");
    }
    for name in ["scale-e.so", "scale-f.so"] {
        assert!(
            engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with(name)),
            "{name} is covered after churn"
        );
    }
    let f_seen = f_seen.expect("rotation reaches F after churn");
    assert!(
        f_seen <= 20,
        "under-cap admission covers F at once: frame {f_seen}"
    );
}

#[test]
fn maps_sweep_refusal_is_reported_even_without_a_deep_scan_slot() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.budget.set_deadline(Some(0));
    let pid = std::process::id();
    let selected = engine.reconcile_slice(&[pid], &BTreeSet::new(), 0);

    assert!(selected.is_empty());
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pid));
    assert_eq!(engine.budget.attempted_io_bytes(), 0);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "process maps sweep" && skip.reason.contains("unavailable")
        }),
        "a refused maps snapshot must remain unknown even when deep scanning cannot run: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(engine.view_table.views.is_empty());
    assert!(engine.publish.modules.is_empty());
}

#[test]
fn maps_sweep_open_failure_is_not_a_successful_empty_snapshot() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    // Linux PIDs are positive signed integers: this name cannot identify a
    // process even if another test creates processes concurrently.
    let pid = u32::MAX;
    let selected = engine.reconcile_slice(&[pid], &BTreeSet::new(), 1);

    assert_eq!(selected, vec![pid], "unknown work remains eligible");
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pid));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "process maps sweep" && skip.reason.contains("unavailable")
        }),
        "open failure must not disappear as an empty maps list: {:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn maps_sweep_success_does_not_invent_unavailable_evidence() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    let pid = std::process::id();
    let selected = engine.reconcile_slice(&[pid], &BTreeSet::new(), 1);

    assert_eq!(selected, vec![pid]);
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pid));
    assert!(engine.budget.attempted_io_bytes() > 0);
    assert!(engine.publish.counters.object_skips.is_empty());
}

#[test]
fn maps_sweep_initial_failure_keeps_unknown_candidates_and_reports_the_gap() {
    let pids = [std::process::id(), u32::MAX];
    let mut budget = CaptureWorkBudget::default();
    let sweep = sweep_process_maps(&pids, &mut budget);
    assert_eq!(sweep.attempted(), 2);
    assert_eq!(sweep.read(), 1);
    assert!(matches!(sweep.snapshots[0].1, MapsSnapshot::Read(_)));
    assert!(matches!(sweep.snapshots[1].1, MapsSnapshot::Unavailable));

    let (hints, skipped) = sweep.into_selection();
    assert_eq!(select_scan_candidates(&hints, &Default::default(), 2, ScanPreference::LowestPid), pids);
    let skipped = skipped.expect("unavailable initial maps need their own evidence");
    assert!(skipped.reason.contains("1 of 2 attempted processes"));
    assert_eq!(
        render::capture_skipped_out(&skipped),
        render::SkippedOut {
            name: "discovery subject".into(),
            reason: DISCOVERY_UNAVAILABLE.into(),
        }
    );
}

/// C7 A4: the sharded phase-1 sweep is the serial one, `MapsSweep` for
/// `MapsSweep` and gap for gap, with the capture I/O ceiling crossed in
/// the middle of a shard and with a deadline crossed in the middle of
/// another (the per-pid clock makes both paths see the same readings).
#[test]
fn sharded_maps_sweep_equals_the_serial_sweep_at_ceilings() {
    thread_local! {
        static PID: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    let pids: Vec<u32> = (1..=64).map(|i| 1000 + i * 2).collect();
    let text = |pid: u32| -> Vec<u8> {
        (0..(1 + pid % 5))
            .map(|line| {
                let start = 0x7000_0000 + u64::from(pid) * 0x10_0000 + u64::from(line) * 0x1000;
                format!(
                    "{start:x}-{:x} r-xp 00000000 08:01 {pid} /usr/lib/libs{pid}.so\n",
                    start + 0x1000
                )
            })
            .collect::<String>()
            .into_bytes()
    };
    let open = |pid: u32| -> std::io::Result<std::io::Cursor<Vec<u8>>> {
        PID.with(|cell| cell.set(pid));
        if pid.is_multiple_of(9) {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        Ok(std::io::Cursor::new(text(pid)))
    };
    let now = || Some(PID.with(std::cell::Cell::get) as u64 * 100);
    let first_half: u64 = pids[..21]
        .iter()
        .filter(|pid| !pid.is_multiple_of(9))
        .map(|pid| text(*pid).len() as u64)
        .sum();
    // Ceiling inside the second of four shards (pids 16..32), deadline
    // inside the third (pids 32..48).
    let cases: [(&str, u64, Option<u64>); 3] = [
        ("unbounded", u64::MAX, None),
        ("capture I/O", first_half + 40, None),
        ("deadline", u64::MAX, Some(u64::from(pids[40]) * 100)),
    ];
    for (what, total_bytes, deadline) in cases {
        let make = || {
            let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: 1 << 20,
                total_bytes,
            });
            budget.set_deadline(deadline);
            budget
        };
        let mut serial_budget = make();
        let serial = sweep_process_maps_with(
            &pids,
            &mut serial_budget,
            1,
            MapsReadLimits::LIVE,
            &open,
            &now,
        );
        for shards in 2..=4 {
            let mut budget = make();
            let sharded = sweep_process_maps_with(
                &pids,
                &mut budget,
                shards,
                MapsReadLimits::LIVE,
                &open,
                &now,
            );
            assert_eq!(sharded, serial, "{what}: {shards} shards");
            assert_eq!(
                budget.maps_sweep_state_for_test(),
                serial_budget.maps_sweep_state_for_test(),
                "{what}: {shards} shards"
            );
        }
        let read = serial.read();
        let (hints, unavailable, gap) = serial.into_selection_with_unavailable();
        assert_eq!(hints.len(), pids.len(), "{what}");
        assert_eq!(unavailable.len(), pids.len() - read, "{what}");
        if what != "unbounded" {
            assert!(
                read < 40,
                "{what}: the ceiling must bite mid-sweep ({read} read)"
            );
            assert!(
                read > 16,
                "{what}: the ceiling must bite past the first shard ({read} read)"
            );
            assert!(gap.is_some(), "{what}");
        }
    }
}

#[test]
fn a_torn_sweep_listing_is_read_again_and_ends_in_the_sweep_gap() {
    const LINES: [&str; 2] = [
        "70000000-70001000 r-xp 00000000 08:01 7 /usr/lib/liba.so\n",
        "70002000-70003000 r-xp 00000000 08:01 8 /usr/lib/libb.so\n",
    ];
    let sweep = |torn: usize| {
        let opens = std::sync::atomic::AtomicUsize::new(0);
        let open = |_: u32| {
            let at = opens.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let [first, second] = LINES;
            let text = if at < torn { [second, first] } else { [first, second] };
            Ok(std::io::Cursor::new(text.concat().into_bytes()))
        };
        let swept = sweep_process_maps_with(
            &[1000],
            &mut CaptureWorkBudget::default(),
            1,
            MapsReadLimits::LIVE,
            &open,
            &|| Some(0),
        );
        (swept.into_selection(), opens.load(std::sync::atomic::Ordering::Relaxed))
    };
    let (settled, _) = sweep(0);
    assert!(settled.1.is_none());
    assert_eq!(sweep(1), (settled, 2));
    let ((hints, gap), opens) = sweep(usize::MAX);
    assert_eq!(opens, scopekit_procfs::maps_read::TORN_MAPS_ATTEMPTS);
    assert!(hints[0].1.is_empty());
    assert!(gap.is_some_and(|gap| gap.subject == "process maps sweep"));
}

#[test]
fn maps_sweep_distinguishes_successful_eof_from_failed_io() {
    struct FailedRead;
    impl std::io::Read for FailedRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("private-error-canary"))
        }
    }
    let mut budget = CaptureWorkBudget::default();
    let mut sweep = MapsSweep::default();
    sweep.record(
        1,
        read_maps_or_refuse(std::io::Cursor::new([]), &mut budget, || Some(1))
            .map_err(|error| error.to_string()),
    );
    sweep.record(
        2,
        read_maps_or_refuse(FailedRead, &mut budget, || Some(1)).map_err(|error| error.to_string()),
    );
    assert!(matches!(&sweep.snapshots[0].1, MapsSnapshot::Read(entries) if entries.is_empty()));
    assert!(matches!(sweep.snapshots[1].1, MapsSnapshot::Unavailable));
    assert_eq!(sweep.read(), 1);
    let (_, skipped) = sweep.into_selection();
    let skipped = skipped.unwrap();
    assert!(!skipped.reason.contains("private-error-canary"));
    assert_eq!(
        render::capture_skipped_out(&skipped).reason,
        DISCOVERY_UNAVAILABLE
    );
}

#[test]
fn maps_sweep_failed_attempt_advances_without_counting_as_read() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_slice_pids_for_test(1);
    let pid = std::process::id();
    engine.scheduler.advance_cursor(pid);
    let pids = [pid, u32::MAX];

    assert_eq!(
        engine.reconcile_slice(&pids, &BTreeSet::new(), 1),
        vec![u32::MAX]
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.reason == "reconciliation sweep covered 0 of 2 observed processes and revalidated 0 retained generations; 1 deferred to the next sweep"
    }));
    assert_eq!(engine.scheduler.cursor_for_test(), Some(u32::MAX));
    assert_eq!(
        engine.reconcile_slice(&pids, &BTreeSet::new(), 1),
        vec![pid],
        "the next slice reaches the process after the failed read"
    );
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pid));
}

#[test]
fn maps_sweep_refusal_does_not_retire_a_retained_generation() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.budget.set_deadline(Some(0));
    let pid = std::process::id();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(7), pid).unwrap());
    assert!(
        engine
            .reconcile_slice(&[pid], &[pid].into_iter().collect(), 0)
            .is_empty()
    );
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].id(), ProcessViewId::for_test(7));
    assert!(engine.view_table.views[0].still_the_same());
    assert!(engine.retire.pending_retirements.is_empty());
    assert!(engine.retire.retirement_intents.is_empty());
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
}
