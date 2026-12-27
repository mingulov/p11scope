
/// Replacing a mapped file by rename never consults: the maps render
/// the mapping deleted; the group joins via `map_files` where
/// privileges allow (else it takes the replaced-file gap before the
/// call site), and either way it never consults, so no key Miss occurs
/// (unlike overwrite, which Misses on its pin change). On the join path
/// the joined group then takes the full path and the identity guard
/// refuses the renamed path without re-reading; on the gap path the
/// group is skipped as replaced-file loss. Either way the twin asserts
/// the exact `2H - 1` hit delta (all but the renamed group hit). It
/// kills a disabled consult via `H > 0`, not a key mutant.
#[test]
fn owned_tree_watch_repeat_after_file_replace_by_rename_misses() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let libc = ["usr/lib/x86_64-linux-gnu/libc.so.6", "usr/lib64/libc.so.6"]
        .into_iter()
        .map(|relative| std::path::PathBuf::from("/").join(relative))
        .find(|candidate| candidate.is_file())
        .expect("a system libc to copy");
    let loader = [
        "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "usr/lib64/ld-linux-x86-64.so.2",
    ]
    .into_iter()
    .map(|relative| std::path::PathBuf::from("/").join(relative))
    .find(|candidate| candidate.is_file())
    .expect("a system loader to rename with");
    let copy = dir.path().join("preload-libc.so.6");
    std::fs::copy(&libc, &copy).expect("copy libc for preloading");
    // The guard returns only after the sleep grandchild exists, so the
    // shell is exec'd and settled before the preload poll below.
    let sleeper = ShWrappedSleep::spawn_preloaded(copy.as_path());
    let mut preloaded = false;
    for _ in 0..100 {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", sleeper.pid()))
            .expect("read sleeper maps");
        if maps.lines().any(|line| line.contains("preload-libc.so.6")) {
            preloaded = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        preloaded,
        "the sleeper maps the preloaded copy (non-vacuous preload)"
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    let _force = ForcePreopenConsultGuard::new();
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    assert_eq!(
        engine.budget.preopen_hits_for_test(),
        0,
        "the cold first visit misses every group"
    );
    engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS));
    let hits_after_second = engine.budget.preopen_hits_for_test();
    assert!(
        hits_after_second > 0,
        "the unchanged repeat hits (non-vacuous reuse): {hits_after_second}"
    );
    let replacement = dir.path().join("replacement.so.6");
    std::fs::copy(&loader, &replacement).expect("stage the replacement file");
    std::fs::rename(&replacement, &copy).expect("rename over the preloaded copy");
    engine.owned_tree_watch(Some(first + 2 * OWNED_WATCH_SCAN_MIN_NS));
    let hits_after_third = engine.budget.preopen_hits_for_test();
    assert_eq!(
        hits_after_third,
        2 * hits_after_second - 1,
        "the renamed group misses while the rest hit: second={hits_after_second} third={hits_after_third}"
    );
    sleeper.close();
}

/// Rotation reaches every member, not just the extremes: with three
/// unproven members the middle pid scans within three runs instead
/// of starving behind the newest and oldest.
#[test]
fn owned_tree_watch_rotation_reaches_the_middle_member() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let me = std::process::id();
    let first_sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let second_sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{me}\n{}\n{}\n", first_sleeper.pid(), second_sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    // Unbounded run budget: this test pins exact per-run scan counts,
    // and a wall budget is inherently load-sensitive.
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS));
    engine.owned_tree_watch(Some(first + 2 * OWNED_WATCH_SCAN_MIN_NS));
    let mut pids = vec![me, first_sleeper.pid(), second_sleeper.pid()];
    pids.sort_unstable();
    for pid in &pids {
        assert_eq!(
            engine
                .owned_watch.owned_watch_members
                .get(pid)
                .map(|entry| entry.scans),
            Some(2),
            "fair rotation scans every member, extremes and middle: {pids:?}"
        );
    }
    first_sleeper.close();

    second_sleeper.close();
}

/// A rotation member that gains a retained view leaves the rotation:
/// the frames own it now, so the watch must not scan it twice.
#[test]
fn owned_tree_watch_prunes_members_that_gain_retained_views() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{me}\n{}\n", sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(1);
    engine.owned_tree_watch(Some(1_000));
    assert!(
        engine.owned_watch.owned_watch_members.contains_key(&sleeper.pid()),
        "the unretained member joins the rotation"
    );
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), sleeper.pid()).expect("sleeper view opens"));
    engine.owned_tree_watch(Some(1_000 + OWNED_WATCH_SCAN_MIN_NS));
    assert!(
        !engine.owned_watch.owned_watch_members.contains_key(&sleeper.pid()),
        "a newly retained member leaves the rotation for the frames"
    );
    sleeper.close();
}

/// Telemetry-only watch scans merge quietly: a scan that finds
/// nothing new must not invalidate the loader-plan cache nor dirty
/// the publication revision, or every 10 ms watch run forces a tail
/// republish and a plan rebuild.
#[test]
fn owned_tree_watch_telemetry_scans_keep_the_loader_plan_cache() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{me}\n{}\n", sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.publish.loader_plan_cache = Some(LoaderPlanCache {
        revision: engine.publish.published_facts_revision,
        broad_admit: engine.selection.broad_admit,
        counter_hint: engine.selection.counter_hint,
        plan: plan_with(0, 0),
    });
    let revision = engine.publish.facts_revision;
    engine.owned_tree_watch(Some(1_000));
    assert_eq!(
        engine.publish.facts_revision, revision,
        "a telemetry-only watch run dirties no publication input"
    );
    assert!(
        engine.publish.loader_plan_cache.is_some(),
        "a telemetry-only watch run keeps the cached loader plan"
    );
    sleeper.close();
}

/// Transient watch view opens charge the capture budget: even a
/// failed open attempted real work, and a ghost member (no view, no
/// scan) proves no scan ran to charge anything else.
#[test]
fn owned_tree_watch_charges_transient_view_opens() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let ghost: u32 = FAKE_PID_FLOOR;
    assert!(
        ProcessView::open(ProcessViewId::for_test(99), ghost).is_err(),
        "the ghost pid must not open"
    );
    std::fs::write(dir.path().join("cgroup.procs"), format!("{ghost}\n"))
        .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    let before = engine.budget.work_units_count();
    engine.owned_tree_watch(Some(1_000));
    assert!(
        engine.budget.work_units_count() > before,
        "the attempted transient open charges the capture budget"
    );
    assert!(
        !engine.owned_watch.owned_watch_members.contains_key(&ghost),
        "an unopenable member still drops at once"
    );
}

/// A budget refusal is not an exit: when the capture budget is
/// stopped, an unopenable member stays in rotation for a later run
/// instead of dropping as departed.
#[test]
fn owned_tree_watch_keeps_members_refused_by_a_stopped_budget() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let ghost: u32 = FAKE_PID_FLOOR;
    assert!(
        ProcessView::open(ProcessViewId::for_test(99), ghost).is_err(),
        "the ghost pid must not open"
    );
    std::fs::write(dir.path().join("cgroup.procs"), format!("{ghost}\n"))
        .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(std::process::id());
    engine.budget.note_io_refusal();
    engine.owned_tree_watch(Some(1_000));
    assert!(
        engine.owned_watch.owned_watch_members.contains_key(&ghost),
        "a budget-refused member stays in rotation"
    );
}

/// The exploration predicate's positive half: a view with a provider
/// module owns; a view with neither module nor claim does not.
#[test]
fn view_owns_provider_pins_the_exploration_predicate() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    engine.view_table.ids.set_next(2);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), std::process::id()).expect("own view opens"));
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), sleeper.pid()).expect("sleeper view opens"));
    assert!(!engine.view_owns_provider(ProcessViewId::for_test(0)));
    assert!(!engine.view_owns_provider(ProcessViewId::for_test(1)));
    let (_fixture, _view, scanned, _pins) = loaded_seed_provider();
    let mut owned = scanned;
    owned.view = ProcessViewId::for_test(1);
    engine.publish.modules.push(ReconciledModule {
        scanned: owned,
        object: PinnedObjectId(7),
        entry_objects: Vec::new(),
        forward_verified: Vec::new(),
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    });
    assert!(
        engine.view_owns_provider(ProcessViewId::for_test(1)),
        "a provider module owns its view"
    );
    assert!(
        !engine.view_owns_provider(ProcessViewId::for_test(0)),
        "a module elsewhere owns nothing here"
    );
    sleeper.close();
}

/// The owned child's scheduled arm moves first: newcomer order that
/// buries the child behind descendants rotates it to the front, and
/// outside owned runs (or when the child is not scheduled) the order
/// stands.
#[test]
fn owned_child_arm_priority_moves_the_scheduled_child_first() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    engine.view_table.ids.set_next(2);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), std::process::id()).expect("own view opens"));
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), sleeper.pid()).expect("sleeper view opens"));
    engine.owned_run.owned_run_pid = Some(std::process::id());
    let ids = vec![ProcessViewId::for_test(0), ProcessViewId::for_test(1)];
    let mut order = vec![1usize, 0];
    assert_eq!(
        engine.owned_child_arm_priority(&ids, &mut order),
        Some(ProcessViewId::for_test(0))
    );
    assert_eq!(order, vec![0, 1], "the scheduled child arms first");
    // The child unscheduled: no priority, order stands.
    let mut backlog = vec![1usize];
    assert_eq!(engine.owned_child_arm_priority(&ids, &mut backlog), None);
    assert_eq!(backlog, vec![1]);
    // Outside owned runs: no priority either.
    engine.owned_run.owned_run_pid = None;
    let mut unordered = vec![1usize, 0];
    assert_eq!(engine.owned_child_arm_priority(&ids, &mut unordered), None);
    assert_eq!(unordered, vec![1, 0]);
    sleeper.close();
}

/// Watch scans count memory-refused races per cause instead of marking
/// generic gaps: the scan already noted the refusal in its noise tally,
/// so the watch merges the count and files no row (a transient member's
/// mid-scan exit is already counted exactly as an exit, and a live
/// member's race retries on backoff — a permanent row for either would
/// mislead).
#[test]
fn absorb_watch_scan_counters_counts_refusals_without_marking_gaps() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    let mut engine = Engine::empty();
    let mut counters = DiscoveryCounters::default();
    let skipped = Skipped {
        subject: "capture discovery".into(),
        reason: "memory scan refused: process generation changed during acquisition".into(),
    };
    // The scan notes every skip it returns (scan_and_pin_with_proof).
    counters.noise.note_skip(&skipped.subject, &skipped.reason);
    counters.object_skips.push(skipped);
    engine.absorb_watch_scan_counters(counters);
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a watch refusal files no gap row"
    );
    assert_eq!(
        engine
            .publish.counters
            .noise
            .count(DiscoveryNoiseClass::ProcessEnded),
        1,
        "the refusal cause still counts exactly once"
    );
}

/// The watch run budget binds time and I/O: either ceiling stops the
/// run's further scans, while a failed clock read alone stops nothing.
#[test]
fn watch_run_over_budget_bounds_time_and_io() {
    assert!(!watch_run_over_budget(
        100,
        100,
        1_000,
        Some(1_000),
        OWNED_WATCH_RUN_BUDGET_NS
    ));
    assert!(watch_run_over_budget(
        100,
        100,
        1_000,
        Some(1_000 + OWNED_WATCH_RUN_BUDGET_NS),
        OWNED_WATCH_RUN_BUDGET_NS
    ));
    assert!(watch_run_over_budget(
        100,
        100 + OWNED_WATCH_RUN_IO_CAP_BYTES,
        1_000,
        Some(1_000),
        OWNED_WATCH_RUN_BUDGET_NS
    ));
    assert!(!watch_run_over_budget(
        100,
        100,
        1_000,
        None,
        OWNED_WATCH_RUN_BUDGET_NS
    ));
}

/// A spent run budget stops the run after its first scan (progress is
/// kept, the rest waits): with a 1 ns budget every run scans exactly
/// one member however many are eligible, deterministically (elapsed
/// wall time is always >= 1 ns on a monotonic clock).
#[test]
fn owned_tree_watch_spent_budget_scans_exactly_one_member_per_run() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let me = std::process::id();
    let first_sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let second_sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n{}\n", first_sleeper.pid(), second_sleeper.pid()),
    )
    .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.owned_watch.owned_watch_run_budget_ns = 1;
    engine.owned_tree_watch(Some(1_000));
    let scans: u32 = engine
        .owned_watch.owned_watch_members
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(scans, 1, "a spent budget scans exactly one member");
    assert_eq!(
        engine.owned_watch.owned_watch_members.len(),
        2,
        "the unscanned member keeps its rotation slot"
    );
    first_sleeper.close();

    second_sleeper.close();
}

/// The lazy user-pid selector stops once its room fills: two user pids
/// taken from five costs two predicate calls, not five — and a full
/// rotation (room zero) costs zero stat reads.
#[test]
fn select_user_pids_lazily_stops_after_limit() {
    let pids = vec![1u32, 2, 3, 4, 5];
    let mut calls = 0usize;
    let out = select_user_pids_lazily(
        &pids,
        |_| {
            calls += 1;
            true
        },
        2,
    );
    assert_eq!(out, vec![1, 2]);
    assert_eq!(calls, 2, "stops after the limit, not all pids");
    let mut calls_zero = 0usize;
    let out_zero = select_user_pids_lazily(
        &pids,
        |_| {
            calls_zero += 1;
            true
        },
        0,
    );
    assert!(out_zero.is_empty());
    assert_eq!(calls_zero, 0, "a full rotation reads no stats");
    // Kernel threads skip without counting toward the room.
    let mut thread_calls = 0usize;
    let mixed = select_user_pids_lazily(
        &[10u32, 11, 12],
        |pid| {
            thread_calls += 1;
            pid != 11
        },
        2,
    );
    assert_eq!(mixed, vec![10, 12]);
    assert_eq!(thread_calls, 3, "skipped threads still cost one read each");
}

/// A table-free proof module for the file-learning tests below:
/// they prove the file only, so run-table harvest (which needs
/// decoded tables or interfaces) must not change their behavior.
fn owned_proof_module_without_tables(key: ObjectKey) -> ScannedModule {
    let mut module = crate::discovery::identity::test_fixture::module(key);
    module.tables.clear();
    module.interfaces.clear();
    module.exports.clear();
    module
}

#[test]
fn learn_owned_proofs_stages_a_scan_proven_file_once() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing = dir.path().join("libprov.so");
    std::fs::write(&backing, "p11scope-fixture:shared-provider-bytes").expect("write backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"ab".repeat(32));
    let pin = pins.pinned().next().expect("one pin");
    let object = pin.id;
    let key = pin.key;
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    // The proving view is a descendant (the sleeper), not the owned
    // child: only transient descendants teach the run their files.
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(7), sleeper.pid()).expect("sleeper view opens"));
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(7),
        path: backing.to_string_lossy().into_owned(),
        object,
        // Naming travels with the proof (pinned by the twins
        // below); staging itself is naming-agnostic.
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: owned_proof_module_without_tables(key),
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the scan-proven file stages exactly once"
    );
    assert_eq!(
        engine.learn.pending_learned[0].display_path,
        backing.to_string_lossy(),
        "the staging carries the scanned spelling"
    );
    // A second proof of the same file stages nothing more.
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "a pending identity never duplicates"
    );
    // Settled identities stay silent even with an empty pending queue.
    let staged = engine.learn.pending_learned.pop().expect("one staged");
    engine
        .learn
        .learned_settled
        .insert(staged.stamp.numbers().into(), staged.stamp);
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert!(
        engine.learn.pending_learned.is_empty(),
        "a settled identity never re-stages"
    );
    // Scopes the run does not own stage nothing.
    engine.owned_run.owned_run_pid = None;
    engine.learn.learned_settled.clear();
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert!(
        engine.learn.pending_learned.is_empty(),
        "an unowned scope stages nothing"
    );
    // The direct child's own files stage nothing either: its view
    // spans the run, so its scan-owned slots never need learning.
    engine.owned_run.owned_run_pid = Some(me);
    let child_proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(0),
        path: backing.to_string_lossy().into_owned(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: owned_proof_module_without_tables(key),
    }];
    engine.learn_owned_proofs(&mut pins, &child_proofs);
    assert!(
        engine.learn.pending_learned.is_empty(),
        "the direct child's files need no learning"
    );
    sleeper.close();
}

/// Learning records whether the proving view was still retained: a
/// retained prover's scan-owned slots persist, so its staging owes no
/// first-use gap when the key is scan-covered; a transient prover's
/// slots retire with it, so its staging still owes the row.
#[test]
fn learn_owned_proofs_records_whether_the_proving_view_was_retained() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let retained_backing = dir.path().join("libretained.so");
    let transient_backing = dir.path().join("libtransient.so");
    std::fs::write(
        &retained_backing,
        "p11scope-fixture:retained-provider-bytes",
    )
    .expect("write retained backing");
    std::fs::write(
        &transient_backing,
        "p11scope-fixture:transient-provider-bytes",
    )
    .expect("write transient backing");
    let mut retained_pins = real_scan_pin(&retained_backing, None, 400, &"ab".repeat(32));
    let mut transient_pins = real_scan_pin(&transient_backing, None, 400, &"cd".repeat(32));
    let retained_pin = retained_pins.pinned().next().expect("one pin");
    let transient_pin = transient_pins.pinned().next().expect("one pin");
    let retained_object = retained_pin.id;
    let transient_object = transient_pin.id;
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(7), sleeper.pid()).expect("sleeper view opens"));
    // A proof from the retained sleeper view and one from a released
    // transient view id (never retained): distinct files, so neither
    // proof dedupes the other.
    let retained_proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(7),
        path: retained_backing.to_string_lossy().into_owned(),
        object: retained_object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: owned_proof_module_without_tables(retained_pin.key),
    }];
    let transient_proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: transient_backing.to_string_lossy().into_owned(),
        object: transient_object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: owned_proof_module_without_tables(transient_pin.key),
    }];
    engine.learn_owned_proofs(&mut retained_pins, &retained_proofs);
    engine.learn_owned_proofs(&mut transient_pins, &transient_proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        2,
        "both proofs stage (distinct files)"
    );
    assert!(
        engine.learn.pending_learned[0].proving_retained,
        "a retained prover stages as retained"
    );
    assert!(
        !engine.learn.pending_learned[1].proving_retained,
        "a transient prover stages as transient"
    );
    sleeper.close();
}

/// Staging stages the proof's stored loader naming and resolves
/// nothing behind the proof: the name was captured under the
/// proving view's pidfd at scan time, since the proving generation
/// may have exited and its pid recycled by an unrelated process. A
/// proof whose capture found the loader gone stages the finite
/// unknown even while the loader reads live.
#[test]
fn learn_owned_proofs_stages_the_proofs_stored_loader_naming() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing = dir.path().join("libprov.so");
    std::fs::write(&backing, "p11scope-fixture:shared-provider-bytes").expect("write backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"ab".repeat(32));
    let object = pins.pinned().next().expect("one pin").id;
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(sleeper.pid());
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(7), sleeper.pid()).expect("sleeper view opens"));
    // The capture found the loader gone: the stored naming is the
    // finite unknown, while the loader reads live (a recycled pid's
    // exe link must never leak into the staged file).
    let pin = pins.pinned().next().expect("one pin");
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(7),
        path: backing.to_string_lossy().into_owned(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: owned_proof_module_without_tables(pin.key),
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the scan-proven file still stages"
    );
    assert_eq!(
        engine.learn.pending_learned[0].loader_exe, None,
        "a gone loader is never named behind the proof"
    );
    assert_eq!(
        engine.learn.pending_learned[0].loader_unknown_reason,
        Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        "the stored finite unknown travels with the proof"
    );
    sleeper.close();
}
