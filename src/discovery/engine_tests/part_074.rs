
/// The empty-shape condition for static-like maps, pinned without a
/// process: file-backed executable mappings of one non-`.so` file
/// settle to no provider shape (`None`), so the settled helper keeps
/// failing loudly on static layouts instead of admitting them (the
/// convergence negative control, independent of TMPDIR spelling).
#[test]
fn e06_settled_shape_rejects_static_like_maps() {
    let maps = vec![
        MapEntry {
            start: 0x400000,
            end: 0x401000,
            file_offset: 0,
            permissions: *b"r--p",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 71,
            raw_path: Some(b"/tmp/work/e06-static-sleeper".to_vec()),
        },
        MapEntry {
            start: 0x401000,
            end: 0x402000,
            file_offset: 0x1000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 71,
            raw_path: Some(b"/tmp/work/e06-static-sleeper".to_vec()),
        },
        MapEntry {
            start: 0x7fff0000,
            end: 0x7fff1000,
            file_offset: 0,
            permissions: *b"r--p",
            device: scopekit_procfs::maps::Device { major: 0, minor: 0 },
            inode: 0,
            raw_path: Some(b"[vdso]".to_vec()),
        },
    ];
    assert!(
        e06_settled_shape(&maps).is_none(),
        "static-like maps settle to no provider shape"
    );
}

/// Control for the empty-shape pin above: one mapped `.so` still
/// settles, so the `None` is the maps' emptiness, not a dead helper.
#[test]
fn e06_settled_shape_accepts_dynamic_like_maps() {
    let maps = vec![MapEntry {
        start: 0x7f000000,
        end: 0x7f001000,
        file_offset: 0,
        permissions: *b"r-xp",
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 72,
        raw_path: Some(b"/usr/lib/x86_64-linux-gnu/libc.so.6".to_vec()),
    }];
    let shape = e06_settled_shape(&maps);
    assert!(
        shape.is_some_and(|shape| shape.len() == 1),
        "dynamic-like maps settle to one provider shape"
    );
}

/// The single-file assertion is non-vacuous: a second mapped file
/// fails it, so the live static tests above prove their children map
/// only the parker.
#[test]
#[should_panic(expected = "maps a second file")]
fn e06_static_single_file_assertion_rejects_a_second_file() {
    let maps = vec![
        MapEntry {
            start: 0x400000,
            end: 0x401000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 71,
            raw_path: Some(b"/tmp/work/e06-static-sleeper".to_vec()),
        },
        MapEntry {
            start: 0x7f000000,
            end: 0x7f001000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 72,
            raw_path: Some(b"/usr/lib/x86_64-linux-gnu/libc.so.6".to_vec()),
        },
    ];
    e06_assert_static_child_single_file(4242, &maps, "e06-static-sleeper");
}

fn e06_write_listing(scope_dir: &Path, pids: &[u32]) {
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(scope_dir.join("cgroup.procs"), listing).expect("a cgroup.procs");
}

/// E06 RED: `max_scan_pids=2` retains two long-lived provider-free views;
/// a third process with a unique provider arrives later. At least eight
/// reconciliation frames must reach it. The oracle is actual deep-scan and
/// admission evidence (plan module, attachable slots, refresh-phase
/// `scan_ms`), never `/proc/maps` visits.
#[test]
fn e06_unique_provider_reached_within_bounded_frames() {
    let sleeps = e06_spawn_sleeps(2);
    let sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "e06-unique");
    let driver = system_scope_build_driver(dir.path());
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // Pin the wall tick quantum: the frame pins below measure discovery
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(
        engine.view_table.views.len(),
        2,
        "both provider-free views are retained"
    );
    assert!(
        (engine.publish.modules.iter())
            .all(|module| module.scanned.is_read_from_file()),
        "no provider is mapped yet"
    );

    let child = system_scope_spawn_loaded(&driver, &provider);
    let newcomer = child.pid();
    let mut pids = sleep_pids.clone();
    pids.push(newcomer);
    e06_write_listing(scope_dir.path(), &pids);

    let mut first_seen = None;
    for frame in 1..=8 {
        refresh_inventory_once(&mut engine);
        assert!(
            engine.view_table.views.len() <= 2,
            "frame {frame}: the cap still binds: {}",
            engine.view_table.views.len()
        );
        if first_seen.is_none()
            && engine
                .publish.plan
                .modules
                .iter()
                .any(|module| module.path.ends_with("e06-unique.so"))
        {
            first_seen = Some(frame);
        }
    }
    let first_seen =
        first_seen.expect("the unique provider is discovered within eight reconciliation frames");
    assert_eq!(
        first_seen, 1,
        "staged before the first frame: first seen at frame {first_seen}"
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == newcomer),
        "the newcomer generation is retained: {:?}",
        engine
            .view_table.views
            .iter()
            .map(|view| view.pid())
            .collect::<Vec<_>>()
    );
    assert!(
        !system_scope_slots_for(&engine, "e06-unique.so").is_empty(),
        "admission produced attachable slots, not just a maps visit"
    );
    assert!(
        engine.publish.counters.scan_ms > 0,
        "the refresh phase ran actual deep scans"
    );
}

/// E06 countercontrol: the same starvation setup with shared-inode
/// endpoints. Both children map the one provider file; rotation must cover
/// both generations while keeping the shared file pinned once (union
/// indices, no duplicate provider).
#[test]
fn e06_shared_inode_control_stays_covered_across_rotation() {
    let sleeps = e06_spawn_sleeps(2);
    let sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "e06-shared");
    let driver = system_scope_build_driver(dir.path());
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // Pin the wall tick quantum: the rotation pins below measure coverage
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 2);

    let child_a = system_scope_spawn_loaded(&driver, &provider);
    let child_b = system_scope_spawn_loaded(&driver, &provider);
    let mut pids = sleep_pids.clone();
    pids.push(child_a.pid());
    pids.push(child_b.pid());
    e06_write_listing(scope_dir.path(), &pids);

    for frame in 1..=8 {
        refresh_inventory_once(&mut engine);
        assert!(
            engine.view_table.views.len() <= 2,
            "frame {frame}: the cap still binds: {}",
            engine.view_table.views.len()
        );
    }
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        kept.contains(&child_a.pid()) && kept.contains(&child_b.pid()),
        "both shared-inode generations are retained: {kept:?}"
    );
    let provider_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.path.ends_with("e06-shared.so"))
        .collect();
    assert_eq!(
        provider_modules.len(),
        2,
        "both generations contribute their scanned module"
    );
    assert_eq!(
        provider_modules[0].object, provider_modules[1].object,
        "the shared file is pinned once across both views"
    );
    assert!(
        !system_scope_slots_for(&engine, "e06-shared.so").is_empty(),
        "the shared provider admits attachable slots"
    );
}

/// Package C: rotation never evicts owned views. A provider view and a
/// sleep share the cap; a newcomer sleep arrives and the provider view
/// takes a refresh (same image) mid-rotation. The provider's pid is
/// retained on every frame — evicted pids always leave the view set for at
/// least one frame (cooldown), so every-frame retention proves non-eviction.
/// Pins stay authoritative: the same capture-local object IDs, the same
/// slots, the same view ID throughout, while the sleeps cycle.
#[test]
fn exploratory_rotation_never_evicts_owned_views() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "owned-never");
    let driver = system_scope_build_driver(dir.path());
    let provider_child = system_scope_spawn_loaded(&driver, &provider);
    let provider_pid = provider_child.pid();
    let sleeps = e06_spawn_sleeps(1);
    let sleep_a = sleeps[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[provider_pid, sleep_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // Pin the wall tick quantum: the retention pins below measure rotation
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 2);
    let provider_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == provider_pid)
        .unwrap()
        .id();
    let slots_before = system_scope_slots_for(&engine, "owned-never.so");
    assert!(!slots_before.is_empty());
    let objects_before: BTreeSet<PinnedObjectId> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.path.ends_with("owned-never.so"))
        .map(|module| module.object)
        .collect();
    assert!(!objects_before.is_empty());

    let newcomer = e06_spawn_sleeps(1);
    let sleep_b = newcomer[0].pid();
    e06_write_listing(scope_dir.path(), &[provider_pid, sleep_a, sleep_b]);
    // A same-image refresh mid-rotation: the rescan must run (deep-scan
    // delta below) and replace with identical content, and the view must
    // arm (it owns a provider, so the ownership gate passes).
    engine.request_refresh(provider_pid, None);
    let scans_before = engine.turnover.deep_scans;

    let mut sleep_a_seen = false;
    let mut sleep_b_seen = false;
    for frame in 1..=8 {
        refresh_inventory_once(&mut engine);
        let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
        assert!(
            kept.contains(&provider_pid),
            "frame {frame}: the owned view is always retained: {kept:?}"
        );
        sleep_a_seen |= kept.contains(&sleep_a);
        sleep_b_seen |= kept.contains(&sleep_b);
    }
    assert!(
        engine.turnover.deep_scans > scans_before,
        "the refresh rescan actually ran"
    );
    assert!(
        !engine
            .loader_registry
            .ids_for_view(provider_view)
            .is_empty(),
        "the refreshed provider view armed its loader context"
    );
    assert!(
        engine.loader.loader_arms >= 1,
        "arming was attempted for the owned view"
    );
    assert_eq!(
        system_scope_slots_for(&engine, "owned-never.so"),
        slots_before,
        "owned slots are stable across refresh and rotation"
    );
    let objects_after: BTreeSet<PinnedObjectId> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.path.ends_with("owned-never.so"))
        .map(|module| module.object)
        .collect();
    assert_eq!(
        objects_after, objects_before,
        "the provider was never re-pinned under a fresh ID"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|view| view.pid() == provider_pid && view.id() == provider_view),
        "the owned view ID is stable"
    );
    assert!(
        engine.turnover.exploratory_evictions >= 1,
        "the sleeps cycled while the provider held its slot"
    );
    assert!(
        sleep_a_seen && sleep_b_seen,
        "rotation reached both sleeps around the owned view"
    );
}

/// Package C: the dirty history pins retired provider evidence. A view ID
/// that ever observed modules is never rotatable — even when it is
/// currently empty — because the capture budget still keys that ID's old
/// runtime evidence and offers no per-view scrub. Marking is proven on a
/// real scan; exclusion is proven by a simulated dirtied sleep (standing in
/// for an emptied provider view, covered behaviorally by the unload test),
/// which rotation must never touch even though it is otherwise evictable.
/// With nothing evictable the newcomer honestly starves with explicit
/// selected-0 evidence: rotation capacity requires evictable views.
#[test]
fn exploratory_eviction_never_recycles_dirty_identities() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "dirty-never");
    let driver = system_scope_build_driver(dir.path());
    let provider_child = system_scope_spawn_loaded(&driver, &provider);
    let provider_pid = provider_child.pid();
    let sleeps = e06_spawn_sleeps(1);
    let sleep_a = sleeps[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[provider_pid, sleep_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    let provider_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == provider_pid)
        .unwrap()
        .id();
    let sleep_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == sleep_a)
        .unwrap()
        .id();
    assert!(
        engine.turnover.exploratory_dirty.contains(&provider_view),
        "a real scan marks the provider view dirty"
    );
    assert!(
        !engine.exploratory_evictable(provider_view),
        "the owned view is not evictable"
    );
    assert!(
        engine.exploratory_evictable(sleep_view),
        "the clean sleep is evictable"
    );
    // The end of an earlier process with this number keeps no view, that of
    // its own process does.
    let book = engine.unseen.clone();
    engine.unseen.ended(sleep_a, 5, true, BTreeSet::new);
    assert!(engine.exploratory_evictable(sleep_view));
    let now = crate::attach::monotonic_ns().unwrap();
    engine.unseen.started(sleep_a, now, true);
    engine.unseen.ended(sleep_a, now + 1, true, BTreeSet::new);
    assert!(!engine.exploratory_evictable(sleep_view));
    engine.unseen = book;

    // Simulate a view that once held runtime evidence and has since gone
    // empty: dirty history alone must block its rotation.
    engine.turnover.exploratory_dirty.insert(sleep_view);
    assert!(
        !engine.exploratory_evictable(sleep_view),
        "dirty history alone blocks eviction"
    );

    let newcomer = e06_spawn_sleeps(1);
    let sleep_b = newcomer[0].pid();
    e06_write_listing(scope_dir.path(), &[provider_pid, sleep_a, sleep_b]);
    for frame in 1..=8 {
        refresh_inventory_once(&mut engine);
        let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
        assert!(
            kept.contains(&provider_pid) && kept.contains(&sleep_a),
            "frame {frame}: nothing rotates without an evictable view: {kept:?}"
        );
        assert!(
            !kept.contains(&sleep_b),
            "frame {frame}: the newcomer honestly waits: {kept:?}"
        );
    }
    assert_eq!(
        engine.turnover.exploratory_evictions, 0,
        "no evictable view means no eviction"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                .contains("live discovery selected 0 new candidates")
        }),
        "starvation stays explicit: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Package C: one tick admits at most the configured new views, under or
/// over the cap; the rest defer with exact evidence and their queued
/// event-driven requests are retained until served. Five newcomers with a
/// tick limit of two drain over three ticks in pid order.
#[test]
fn refresh_tick_bounds_new_admissions_with_explicit_deferral() {
    let first = e06_spawn_sleeps(1);
    let mut pids: Vec<u32> = first.iter().map(|guard| guard.pid()).collect();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);

    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_max_new_views_for_test(2);

    let rest = e06_spawn_sleeps(5);
    let mut more: Vec<u32> = rest.iter().map(|guard| guard.pid()).collect();
    more.sort_unstable();
    pids.extend(more.iter().copied());
    e06_write_listing(scope_dir.path(), &pids);
    // The highest pid defers twice; its queued request must survive both.
    engine.request_refresh(more[4], None);

    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 3, "two of five newcomers drain first");
    assert!(
        engine.refresh_queue.contains_key(&more[4]),
        "the deferred request is retained, not dropped"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason
                    == "new processes pending beyond the tick admission limit; deferred to the next tick"
        }),
        "the deferral is exact: {:?}",
        engine.publish.counters.object_skips
    );

    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 5, "two more drain next");
    assert!(
        engine.refresh_queue.contains_key(&more[4]),
        "still retained after the second deferral"
    );

    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 6, "the last newcomer drains third");
    assert!(
        engine.refresh_queue.contains_key(&more[4]),
        "the served admission owes one prompt re-verify"
    );
    // The re-verify is serviced next tick and then clears.
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.refresh_queue.contains_key(&more[4]),
        "the serviced re-verify clears"
    );
    let mut kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    kept.sort_unstable();
    let mut expected = pids.clone();
    expected.sort_unstable();
    assert_eq!(kept, expected, "every newcomer is eventually admitted");
}

/// A failed low-PID admission must not occupy every bounded tick forever.
/// The reaped child stays in this owned listing to model a persistently
/// unreadable process; a later live child must still get its turn.
#[test]
fn failed_newcomer_does_not_starve_later_process_admission() {
    let first = e06_spawn_sleeps(1);
    let first_pid = first[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[first_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).unwrap();
    engine.scheduler.set_max_new_views_for_test(1);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);

    let mut newcomers = e06_spawn_sleeps(2);
    newcomers.sort_by_key(SystemScopeChildGuard::pid);
    let failed_pid = newcomers[0].pid();
    let later_pid = newcomers[1].pid();
    newcomers[0]
        .reap()
        .expect("reap the owned failed candidate");
    e06_write_listing(scope_dir.path(), &[first_pid, failed_pid, later_pid]);
    engine.request_refresh(later_pid, None);

    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.view_table.views.len(),
        1,
        "the first tick attempts only the failed PID"
    );
    assert!(engine.refresh_queue.contains_key(&later_pid));

    refresh_inventory_once(&mut engine);
    let kept: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::pid).collect();
    assert_eq!(
        kept,
        BTreeSet::from([first_pid, later_pid]),
        "the next bounded tick reaches the live child after the failed PID"
    );
    assert!(
        engine.refresh_queue.contains_key(&later_pid),
        "the served admission owes one prompt re-verify"
    );

    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.view_table.views.len(),
        2,
        "retrying the failed PID duplicates no view"
    );
    assert!(
        !engine.refresh_queue.contains_key(&later_pid),
        "the serviced re-verify clears"
    );
}
/// Package C: a zero deep-scan quantum defers the whole phase — refreshed
/// views and new admissions alike — with exact evidence and zero scans;
/// restoring the quantum serves everything next tick. Extremes only, so no
/// wall-time flakes: the quantum is either already expired or unreachable.
#[test]
fn refresh_tick_deep_scan_quantum_defers_with_evidence() {
    let first = e06_spawn_sleeps(1);
    let kept_pid = first[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[kept_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);

    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    let rest = e06_spawn_sleeps(2);
    let more: Vec<u32> = rest.iter().map(|guard| guard.pid()).collect();
    e06_write_listing(scope_dir.path(), &[kept_pid, more[0], more[1]]);
    engine.request_refresh(kept_pid, None);
    engine.scheduler.set_tick_quantum_ns_for_test(0);
    let scans_before = engine.turnover.deep_scans;

    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.turnover.deep_scans, scans_before,
        "an expired quantum scans nothing"
    );
    assert_eq!(engine.view_table.views.len(), 1, "no admission runs past the quantum");
    assert!(
        engine.refresh_queue.contains_key(&kept_pid),
        "the refreshed request is retained"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason
                    == "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
        }),
        "the refreshed deferral is exact: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason
                    == "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
        }),
        "the admission deferral is exact: {:?}",
        engine.publish.counters.object_skips
    );

    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 3, "everything drains once unblocked");
    assert!(
        !engine.refresh_queue.contains_key(&kept_pid),
        "the served refresh clears"
    );
    assert!(
        engine.refresh_queue.contains_key(&more[0])
            && engine.refresh_queue.contains_key(&more[1]),
        "each served admission owes one prompt re-verify: {:?}",
        engine.refresh_queue
    );
    // The re-verifies are serviced next tick and then clear.
    refresh_inventory_once(&mut engine);
    assert!(
        engine.refresh_queue.is_empty(),
        "serviced re-verifies clear: {:?}",
        engine.refresh_queue
    );
}
/// Cancellation also bounds filesystem proof before admission. The request
/// and released ID survive that refusal, so real polling can recover the
/// same child and provider after cancellation clears. The tick quantum is
/// untouched: capture cancellation and scheduler deferral are independent.
#[test]
fn refresh_tick_cancellation_defers_new_work_with_evidence() {
    let sleeps = e06_spawn_sleeps(2);
    let sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "cancel-unique");
    let driver = system_scope_build_driver(dir.path());
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // The expired budget below is what refuses the newcomer. The tick's own
    // wall-time slice must not: a loaded machine can use it up before the
    // newcomer is tried, and then there is no refusal to record.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let child = system_scope_spawn_loaded(&driver, &provider);
    let newcomer = child.pid();
    let mut pids = sleep_pids.clone();
    pids.push(newcomer);
    e06_write_listing(scope_dir.path(), &pids);
    engine.request_refresh(newcomer, None);
    let original_request = engine.refresh_queue[&newcomer].clone();
    let next_view_id = engine.view_table.ids.next();
    let dirty_before = engine.turnover.exploratory_dirty.clone();
    engine.budget.set_deadline(Some(0));

    // Ordinary frames cannot reach the newcomer (no free slots); the queued
    // request survives them. Cadence 2: only frame 1 is ordinary before
    // the frame-2 reconcile.
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.view_table.views.iter().any(|view| view.pid() == newcomer),
        "frame 1: no slot means no attempt yet"
    );
    assert!(
        engine.refresh_queue.contains_key(&newcomer),
        "the queued request survives the ordinary frames"
    );

    // The reconcile cannot mint a view without its filesystem proof.
    let bytes_before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.view_table.views.iter().any(|view| view.pid() == newcomer),
        "an expired budget cannot mint a newcomer view"
    );
    assert!(
        (engine.publish.modules.iter())
            .all(|module| module.scanned.is_read_from_file()),
        "nothing was verified, so nothing mapped is published"
    );
    assert_eq!(
        engine.budget.attempted_io_bytes() - bytes_before,
        0,
        "cancellation charges no bytes"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == UNREADABLE_MEMBER_SUBJECT && skip.reason == UNREADABLE_MEMBER_REASON
            })
            .count(),
        1,
        "the constructor refusal has one finite public evidence record"
    );
    assert_eq!(engine.budget.stopped_reason(), Some(SCAN_DEADLINE_REASON));
    let noise = engine.publish.counters.noise.lines();
    assert!(noise.contains(&format!(
        "p11scope: discovery: process-view: discovery skipped process view - the process generation could not be retained: {SCAN_DEADLINE_REASON}"
    )), "the scrubbed bounded diagnostic preserves the actual deadline: {noise:?}");
    assert_eq!(engine.refresh_queue.get(&newcomer), Some(&original_request));
    assert_eq!(engine.turnover.exploratory_dirty, dirty_before);
    assert!(engine.getter.loader_contexts.is_empty());
    assert_eq!(engine.view_table.ids.next(), next_view_id, "refusal burns no ID");
    let released: BTreeSet<_> = engine.view_table.ids.retired().iter().copied().collect();
    assert_eq!(
        released.len(),
        engine.view_table.ids.retired().len(),
        "no double release"
    );
    assert_eq!(released.len(), 1, "the unadmitted reservation returns once");
    let retry_id = ProcessViewId::for_test(*released.first().unwrap());
    assert!(!engine.view_table.views.iter().any(|view| view.id() == retry_id));
    let active: BTreeSet<_> = engine.view_table.views.iter().map(|view| view.id().get()).collect();
    assert!(active.is_disjoint(&released));
    assert_eq!(active.len() + released.len(), next_view_id as usize);

    // Clearing cancellation lets the queued request recover the actual child.
    engine.budget.set_deadline(None);
    for _ in 3..=4 {
        refresh_inventory_once(&mut engine);
    }
    let newcomer_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == newcomer)
        .expect("the same child is admitted after cancellation")
        .id();
    assert_eq!(
        newcomer_view, retry_id,
        "recovery reuses the released reservation"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .find(|view| view.id() == newcomer_view)
            .unwrap()
            .still_the_same()
    );
    assert!(
        !engine.refresh_queue.contains_key(&newcomer),
        "the original request completes"
    );
    assert_eq!(engine.view_table.ids.next(), next_view_id);
    assert!(!engine.view_table.ids.retired().contains(&newcomer_view.get()));
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.path.ends_with("cancel-unique.so")
                && module.scanned.view == newcomer_view),
        "the polling rescan recovers the provider after cancellation"
    );
    assert!(
        engine.turnover.exploratory_dirty.contains(&newcomer_view),
        "the verifying scan marks the view dirty"
    );
    assert!(
        !engine
            .loader_registry
            .ids_for_view(newcomer_view)
            .is_empty(),
        "the upgraded view arms its loader context"
    );
    assert!(
        !system_scope_slots_for(&engine, "cancel-unique.so").is_empty(),
        "recovery admits attachable slots"
    );
}

/// Package C: the per-tick oracle measures actual deep scans and hook arms,
/// never `/proc/maps` visits. On the E06 shape (cap 2, two sleeps, one
/// newcomer provider): ordinary full ticks move nothing (no maps sweep, no
/// scans, no arms); the reconcile tick deep-scans exactly the newcomer
/// admission plus the survivor's polling rescan, attempts exactly the
/// newcomer's loader arm (the gate skips the provider-free survivor), and
/// re-reads maps; later reconciles rescan only the polling survivor while
/// the owned newcomer is never re-polled.
#[test]
fn per_tick_accounting_measures_deep_scans_hooks_and_maps_separately() {
    let sleeps = e06_spawn_sleeps(2);
    let sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "acct-unique");
    let driver = system_scope_build_driver(dir.path());
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(2));

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // Discovery scans but never arms: arming needs the session/refresh path.
    assert_eq!(engine.turnover.deep_scans, 2, "both initial views were deep-scanned");
    assert_eq!(engine.loader.loader_arms, 0, "discovery alone arms nothing");
    // The oracle counts scans, arms and maps reads, not wall time: lift the
    // wall-clock deep-scan and reconcile quanta, which under parallel-test
    // load deferred scans to the next tick and shifted the exact counts.
    // The quanta keep their own tests (a zero tick quantum defers, above).
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);

    let child = system_scope_spawn_loaded(&driver, &provider);
    let newcomer = child.pid();
    let mut pids = sleep_pids.clone();
    pids.push(newcomer);
    e06_write_listing(scope_dir.path(), &pids);

    // Cadence 2: reconciles land on the even frames; the odd frames stay
    // quiet. The per-frame work pins below are unchanged, only their
    // frames move.
    let quiet_frame = |engine: &mut Engine, frame: u32| {
        let (scans, arms, bytes) = (
            engine.turnover.deep_scans,
            engine.loader.loader_arms,
            engine.budget.attempted_io_bytes(),
        );
        refresh_inventory_once(engine);
        assert_eq!(
            (engine.turnover.deep_scans - scans, engine.loader.loader_arms - arms),
            (0, 0),
            "ordinary full frame {frame} scans and arms nothing"
        );
        assert_eq!(
            engine.budget.attempted_io_bytes() - bytes,
            0,
            "ordinary full frame {frame} reads no maps either"
        );
    };
    quiet_frame(&mut engine, 1);
    let (scans, arms, bytes) = (
        engine.turnover.deep_scans,
        engine.loader.loader_arms,
        engine.budget.attempted_io_bytes(),
    );
    refresh_inventory_once(&mut engine);
    // The newcomer admission scans once; the survivor's polling rescan runs
    // the standard pre- plus post-retirement pair.
    assert_eq!(
        engine.turnover.deep_scans - scans,
        3,
        "the reconcile tick scans the newcomer plus the survivor's polling rescan pair"
    );
    assert_eq!(
        engine.loader.loader_arms - arms,
        1,
        "only the provider newcomer is armed; the gate skips the survivor"
    );
    assert!(
        engine.budget.attempted_io_bytes() - bytes > 0,
        "the reconcile slice re-read maps"
    );
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.path.ends_with("acct-unique.so")),
        "the newcomer provider is admitted on the reconcile"
    );
    quiet_frame(&mut engine, 3);
    let (scans, arms, bytes) = (
        engine.turnover.deep_scans,
        engine.loader.loader_arms,
        engine.budget.attempted_io_bytes(),
    );
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.turnover.deep_scans - scans,
        2,
        "the next reconcile runs only the survivor's polling rescan pair"
    );
    assert_eq!(
        engine.loader.loader_arms - arms,
        0,
        "nothing newly armable appears"
    );
    quiet_frame(&mut engine, 5);
    assert!(
        engine.budget.attempted_io_bytes() - bytes > 0,
        "maps are re-read every reconcile"
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == newcomer),
        "the owned newcomer stays retained throughout"
    );
}
