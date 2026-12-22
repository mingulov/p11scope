/// The owned pre-exec loader arming accepts a run cgroup scope naming
/// the held child, exactly as it accepts the exact PID scope: the
/// barrier-held child is discovered, armed, and never released here
/// (dropping it exits 127 behind the closed barrier).
#[test]
fn owned_loader_prearm_arms_beside_a_run_cgroup_naming_the_child() {
    let (fixture, _, _, _) = loaded_seed_provider();
    let child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", child.pid()),
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = crate::scope::cgroup(dir.path()).unwrap();
    engine.view_table.next_view_id = 1;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), child.pid()).unwrap());
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    assert!(matches!(
        engine
            .arm_owned_loader_before_release(
                &child,
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new()
            )
            .unwrap(),
        OwnedLoaderPrearmOutcome::Armed
    ));
}
/// Module-only skips owned initial-set loader arming entirely: no
/// loader context binds, no dynamic-loader attach runs, and no
/// initial-set partial gap files (the mode simply never arms it).
#[test]
fn module_only_owned_prearm_never_arms_loader() {
    let (fixture, _, _, _) = loaded_seed_provider();
    let child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.next_view_id = 1;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), child.pid()).unwrap());
    engine.inputs.module_only = vec![fixture._dir.path().join("seed-provider.so")];
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let outcome = engine
        .arm_owned_loader_before_release(
            &child,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        matches!(outcome, OwnedLoaderPrearmOutcome::Unavailable),
        "module-only declines without arming"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId(0))
            .is_empty(),
        "no loader context armed"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "owned initial-set discovery"),
        "skipped by mode, not a partial gap: {:?}",
        engine.publish.counters.object_skips
    );
}
/// Module-only revalidation is a no-op: no initial-set fallback runs,
/// no partial gap files, and the outcome reads required-complete.
#[test]
fn module_only_owned_revalidate_never_falls_back() {
    let (fixture, _, _, _) = loaded_seed_provider();
    let child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.next_view_id = 1;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), child.pid()).unwrap());
    engine.inputs.module_only = vec![fixture._dir.path().join("seed-provider.so")];
    let mut session = ScriptedSession::default();
    let outcome = engine
        .revalidate_owned_session_with(&child, &mut session, &mut Engine::collect_discovery_records)
        .unwrap();
    assert!(!outcome.changed && outcome.required_complete);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "owned initial-set discovery"),
        "no fallback gap: {:?}",
        engine.publish.counters.object_skips
    );
}
#[test]
fn engine_retains_pid_reports_live_views_only() {
    let mut engine = Engine::empty();
    assert!(
        !engine.retains_pid(std::process::id()),
        "an empty engine retains nothing"
    );
    engine.view_table.next_view_id = 1;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), std::process::id()).expect("own view opens"));
    assert!(
        engine.retains_pid(std::process::id()),
        "a live view for the pid retains it"
    );
    assert!(!engine.retains_pid(u32::MAX), "no view, no retention");
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(sleeper.pid());
    let stale_pid = sleeper.pid();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(1), stale_pid).expect("sleeper view opens"));
    assert!(engine.retains_pid(stale_pid), "a live view retains its pid");
    sleeper.close();
    assert!(
        !engine.retains_pid(stale_pid),
        "a reaped view retains nothing"
    );
}
#[test]
fn engine_pid_target_pin_returns_the_named_view_pin() {
    let mut engine = Engine::empty();
    assert!(
        engine.pid_target_pin(std::process::id()).is_none(),
        "an empty engine holds no pin"
    );
    engine.view_table.next_view_id = 1;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), std::process::id()).expect("own view opens"));
    let pin = engine
        .pid_target_pin(std::process::id())
        .expect("the named view keeps its pin");
    assert_eq!(pin.pid(), std::process::id());
    assert!(pin.still_the_same(), "the live pin brackets its own view");
    assert!(
        std::sync::Arc::ptr_eq(&pin, engine.view_table.views[0].retained_pin_arc()),
        "the accessor shares the view allocation, never a reopen"
    );
    assert!(engine.pid_target_pin(u32::MAX).is_none(), "no view, no pin");
}
#[test]
fn loader_arming_gate_spares_the_owned_run_child_under_tree_scope() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    engine.view_table.next_view_id = 2;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), std::process::id()).expect("own view opens"));
    let mut sleeper = SettledChild::spawn();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(1), sleeper.id()).expect("sleeper view opens"));
    // Provider-free under a generation-admitting scope: both gate.
    assert!(engine.loader_arming_gated(ProcessViewId(0)));
    assert!(engine.loader_arming_gated(ProcessViewId(1)));
    // Owned run tree (E1): every member arms so short-lived
    // descendants catch first use, not just the named child.
    engine.owned_run.owned_run_pid = Some(std::process::id());
    assert!(!engine.loader_arming_gated(ProcessViewId(0)));
    assert!(!engine.loader_arming_gated(ProcessViewId(1)));
    // Scopes the run does not own keep exploration: the same
    // provider-free members gate once ownership clears.
    engine.owned_run.owned_run_pid = None;
    assert!(engine.loader_arming_gated(ProcessViewId(0)));
    assert!(engine.loader_arming_gated(ProcessViewId(1)));
    // Exact-PID scope never gates (base behavior, unaffected).
    engine.inputs.scope = Scope::Pid(1);
    engine.owned_run.owned_run_pid = None;
    assert!(!engine.loader_arming_gated(ProcessViewId(0)));
    assert!(!engine.loader_arming_gated(ProcessViewId(1)));
    sleeper.kill().expect("kill sleeper");
    sleeper.wait().expect("reap sleeper");
}
#[test]
fn owned_tree_watch_tracks_unseen_members_and_scans_newest_plus_oldest() {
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
    // Unbounded run budget: this test pins exact per-run scan counts,
    // and a wall budget is inherently load-sensitive (the budget
    // mechanism itself is pinned separately with a tight budget).
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    engine.owned_tree_watch(Some(1_000));
    assert_eq!(
        engine.owned_watch.owned_watch_unproven.len(),
        2,
        "unseen members join the rescan rotation"
    );
    assert!(
        engine.owned_watch.owned_watch_seen.contains_key(&me)
            && engine.owned_watch.owned_watch_seen.contains_key(&sleeper.pid()),
        "noticed members take first-seen times"
    );
    assert!(
        engine.refresh_queue.is_empty() && engine.newcomer.newcomer_first_seen.is_empty(),
        "the watch never queues frame work nor marks (exits gap exactly)"
    );
    // Newest plus oldest scan per run (neither maps a provider, so
    // both stay unproven for the rotation).
    let scanned: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(scanned, 2, "newest plus oldest scan per watch run");
    assert!(engine.learn.pending_learned.is_empty(), "no proof, no staging");
    // Within the throttle window nothing reruns.
    engine.owned_tree_watch(Some(1_000 + 1_000_000));
    let rerun: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(rerun, 2, "watch work throttles across ticks");
    // Past the window the rotation scans both members again.
    engine.owned_tree_watch(Some(1_000 + OWNED_WATCH_SCAN_MIN_NS));
    let rotated: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(rotated, 4, "the rotation advances past the throttle");
    assert!(
        engine
            .owned_watch.owned_watch_unproven
            .values()
            .all(|entry| entry.scans == 2),
        "fair rotation reaches every member"
    );
    // Scopes the run does not own stay quiet (increasing clocks so
    // the throttle cannot vacate the gate assertions).
    engine.owned_run.owned_run_pid = None;
    engine.owned_watch.owned_watch_unproven.clear();
    engine.owned_tree_watch(Some(100_000_000));
    assert!(
        engine.owned_watch.owned_watch_unproven.is_empty(),
        "an unowned cgroup scope stays quiet"
    );
    engine.owned_run.owned_run_pid = Some(me);
    engine.inputs.scope = Scope::Pid(me);
    engine.owned_tree_watch(Some(200_000_000));
    assert!(
        engine.owned_watch.owned_watch_unproven.is_empty(),
        "a degraded exact-PID run has no tree to watch"
    );
    sleeper.close();
}
#[test]
fn owned_tree_watch_skips_retained_prunes_exited_and_aged_members() {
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
    engine.view_table.next_view_id = 1;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), me).expect("own view opens"));
    engine.owned_tree_watch(Some(1_000));
    assert!(
        !engine.owned_watch.owned_watch_unproven.contains_key(&me),
        "a retained member stays with the frames"
    );
    assert!(
        engine.owned_watch.owned_watch_unproven.contains_key(&sleeper.pid()),
        "an unretained member joins the rotation"
    );
    assert_eq!(
        engine.owned_watch.owned_watch_unproven[&sleeper.pid()].scans,
        1,
        "one member scans once when newest and oldest coincide"
    );
    assert!(
        !engine.owned_watch.owned_watch_seen.contains_key(&me),
        "a retained member is never noticed"
    );
    // A member that leaves the tree drops at the next run.
    std::fs::write(dir.path().join("cgroup.procs"), format!("{me}\n"))
        .expect("rewrite cgroup.procs");
    engine.owned_tree_watch(Some(1_000 + OWNED_WATCH_SCAN_MIN_NS));
    assert!(
        engine.owned_watch.owned_watch_unproven.is_empty(),
        "a departed member leaves the rotation"
    );
    // A member that never proves a provider ages out at the horizon,
    // so a stable tree costs no steady-state scans.
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{me}\n{}\n", sleeper.pid()),
    )
    .expect("rewrite cgroup.procs");
    let rejoined = 1_000 + 2 * OWNED_WATCH_SCAN_MIN_NS;
    engine.owned_tree_watch(Some(rejoined));
    assert!(
        engine.owned_watch.owned_watch_unproven.contains_key(&sleeper.pid()),
        "the member rejoins while live"
    );
    engine.owned_tree_watch(Some(rejoined + OWNED_WATCH_RESCAN_HORIZON_NS));
    assert!(
        engine.owned_watch.owned_watch_unproven.is_empty(),
        "an unproven member ages out at the horizon"
    );
    sleeper.close();
}
/// A re-noticed member keeps its original first-seen time: a live but
/// transiently unopenable member (its view fails to open, so the scan
/// drops it from rotation) rejoins with its old clock, not a fresh one,
/// so it still ages out at the 5 s horizon instead of pinning a slot.
#[test]
fn owned_tree_watch_renotice_keeps_first_seen_time() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let me = std::process::id();
    // A fake pid that stays listed as live but never opens as a view:
    // every scan drops it from rotation, every watch re-notices it.
    let ghost: u32 = 424242;
    assert!(
        ProcessView::open(ProcessViewId(99), ghost).is_err(),
        "the ghost pid must not open"
    );
    std::fs::write(dir.path().join("cgroup.procs"), format!("{me}\n{ghost}\n"))
        .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.next_view_id = 100;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(0), me).expect("own view opens"));
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    // The ghost was noticed (fail-closed user) then dropped from rotation
    // when its view failed to open — but its first-seen stays.
    assert!(
        !engine.owned_watch.owned_watch_unproven.contains_key(&ghost),
        "an unopenable member leaves rotation at once"
    );
    assert_eq!(
        engine.owned_watch.owned_watch_seen.get(&ghost).copied(),
        Some(first),
        "the first notice takes the clock"
    );
    // A later watch re-notices the still-live ghost: the clock must not
    // refresh, or the member never ages out.
    let later = first + OWNED_WATCH_SCAN_MIN_NS;
    engine.owned_tree_watch(Some(later));
    assert_eq!(
        engine.owned_watch.owned_watch_seen.get(&ghost).copied(),
        Some(first),
        "a re-noticed member keeps its original first-seen time"
    );
    // And it still ages out at the horizon from the original clock.
    engine.owned_tree_watch(Some(first + OWNED_WATCH_RESCAN_HORIZON_NS));
    assert!(
        !engine.owned_watch.owned_watch_seen.contains_key(&ghost)
            || engine
                .owned_watch.owned_watch_seen
                .get(&ghost)
                .is_some_and(|seen| *seen == first),
        "the ghost never refreshes past the horizon: {:?}",
        engine.owned_watch.owned_watch_seen.get(&ghost)
    );
}
/// An unproven member that scans clean backs off: after two prompt
/// scans it is not rescanned until its backoff expires, so
/// provider-free mapping-heavy members stop burning every frame,
/// while a slow starter still gets a rescan once the delay passes.
#[test]
fn owned_tree_watch_backs_off_unproductive_members() {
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
    // Unbounded run budget: this test pins exact per-run scan counts,
    // and a wall budget is inherently load-sensitive.
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    // Every member counts as expensive here: this test pins the backoff
    // itself (cheap members keep the cadence, pinned separately).
    engine.owned_watch.owned_watch_cheap_scan_bytes = 0;
    let scans = |engine: &Engine| {
        engine
            .owned_watch.owned_watch_unproven
            .values()
            .map(|entry| entry.scans)
            .sum::<u32>()
    };
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    assert_eq!(scans(&engine), 2, "fresh members scan promptly");
    let second = first + OWNED_WATCH_SCAN_MIN_NS;
    engine.owned_tree_watch(Some(second));
    assert_eq!(scans(&engine), 4, "the first rescan stays prompt");
    // Inside the second backoff nothing rescans.
    engine.owned_tree_watch(Some(second + OWNED_WATCH_SCAN_MIN_NS));
    assert_eq!(
        scans(&engine),
        4,
        "unproductive members back off instead of rescanning"
    );
    // Past the backoff the rotation resumes.
    engine.owned_tree_watch(Some(second + 25_000_000));
    assert_eq!(scans(&engine), 6, "a slow starter still gets rescanned");
    sleeper.close();
}
/// Pre-open facts consult: a watch repeat over an unchanged member reuses
/// the proven file facts instead of reopening and re-proving every
/// mapping. The rotation still visits the member (its visit count grows),
/// but the repeat reads ~maps-only bytes while the first visit reads
/// whole files. Only the member is watched: the test runner's own maps
/// churn (allocator mmaps) would force re-examination and make the
/// counts nondeterministic. The member is `sh` (three mappings on every
/// host); the guard reaps the `sleep` grandchild with the shell, so no
/// orphan pollutes system-wide enumerations. The consult is forced on:
/// production gates it on overlayfs / 9p mounts, which lib tests never
/// see.
#[test]
fn owned_tree_watch_repeat_over_unchanged_member_reads_no_file_bytes() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let sleeper = ShWrappedSleep::spawn();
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
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    let io_after_first = engine.budget.attempted_io_bytes();
    assert!(
        io_after_first > 30_000,
        "the first visit reads file bytes (non-vacuous): {io_after_first}"
    );
    let scans_after_first: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(scans_after_first, 1, "one visit after the first run");
    engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS));
    let scans_after_second: u32 = engine
        .owned_watch.owned_watch_unproven
        .values()
        .map(|entry| entry.scans)
        .sum();
    assert_eq!(
        scans_after_second, 2,
        "the rotation still visits the member"
    );
    let io_second = engine
        .budget
        .attempted_io_bytes()
        .saturating_sub(io_after_first);
    assert!(
        io_second < 5_000,
        "the unchanged repeat reuses proven facts (maps-only bytes): second-run bytes={io_second}"
    );
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    sleeper.close();
}
/// The cheap repeat performs no provider metadata reads: a hit opens
/// nothing and fstats nothing, while a full examination opens and pins
/// every mapping. (Per-pass work without a charge is an INV-2 finding
/// class; the hit path charges its own lookups instead.)
#[test]
fn owned_tree_watch_repeat_over_unchanged_member_reads_no_provider_metadata() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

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
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
    let first = 1_000u64;
    let count_first = std::rc::Rc::new(std::cell::Cell::new(0u32));
    {
        let count_first = count_first.clone();
        crate::discovery::identity::provider_metadata_read_test::observe(
            move |_| count_first.set(count_first.get() + 1),
            || engine.owned_tree_watch(Some(first)),
        );
    }
    assert!(
        count_first.get() > 4,
        "the first visit reads provider metadata (non-vacuous): {}",
        count_first.get()
    );
    let count_second = std::rc::Rc::new(std::cell::Cell::new(0u32));
    {
        let count_second = count_second.clone();
        crate::discovery::identity::provider_metadata_read_test::observe(
            move |_| count_second.set(count_second.get() + 1),
            || engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS)),
        );
    }
    assert!(
        count_second.get() * 2 < count_first.get(),
        "the unchanged repeat reads no provider metadata (hit opens nothing): first={} second={}",
        count_first.get(),
        count_second.get()
    );
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    sleeper.close();
}
/// The consult misses when the file changed: overwriting a member-mapped
/// file between two watch runs re-reads it, while unchanged mappings
/// reuse. Guard: passes before (everything re-reads) and after (only the
/// changed file re-reads); an always-hit cache fails it (nothing re-read).
/// The member is `sh` (dynamically linked everywhere, unlike the static
/// Rust `sleep` on some hosts) waiting on a `sleep 600` grandchild and
/// preloading a tmpfs copy of libc so the test owns the bytes it
/// overwrites; the maps check keeps a silently ignored preload from going
/// vacuous. The guard reaps the `sleep` grandchild with the shell, so no
/// orphan pollutes system-wide enumerations.
#[test]
fn owned_tree_watch_repeat_after_file_overwrite_rereads_the_file() {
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
    .expect("a system loader to overwrite with");
    let copy = dir.path().join("preload-libc.so.6");
    std::fs::copy(&libc, &copy).expect("copy libc for preloading");
    let copied = std::fs::metadata(&copy).expect("the preloaded copy exists");
    assert!(
        copied.is_file() && copied.len() > 100_000,
        "the preloaded copy is a real file: {copied:?}"
    );
    // The guard returns only after the sleep grandchild exists, so the
    // shell is exec'd and settled before the preload poll below.
    let sleeper = ShWrappedSleep::spawn_preloaded(copy.as_path());
    // The guard already settled the member; this poll asserts the
    // preload mapping is really present (non-vacuous below).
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
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    let io_after_first = engine.budget.attempted_io_bytes();
    assert!(
        io_after_first > 30_000,
        "the first visit reads file bytes (non-vacuous): {io_after_first}"
    );
    std::fs::copy(&loader, &copy).expect("overwrite the preloaded copy");
    engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS));
    let io_second = engine
        .budget
        .attempted_io_bytes()
        .saturating_sub(io_after_first);
    assert!(
        io_second > 5_000,
        "the changed file is re-read (not served stale): second-run bytes={io_second}"
    );
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    sleeper.close();
}
/// Manifest getter targets always take the full path: a member with a
/// getter-matched mapping re-opens that mapping every visit (its getter
/// logic needs the open file) while other mappings reuse proven facts.
/// Hybrid: the reuse comparison is red before (everything re-opens) and
/// green after (only the getter target does); the re-read floor passes
/// both, and a consult that ignores the getter list fails it (it would
/// open nothing). The member is `sh` (three mappings); the getter list
/// names its executable only.
#[test]
fn owned_tree_watch_repeat_getter_match_takes_full_path() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let sleeper = ShWrappedSleep::spawn();
    let exe = std::fs::metadata(format!("/proc/{}/exe", sleeper.pid())).expect("stat shell exe");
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
    engine
        .budget
        .set_getter_objects(vec![(exe.dev(), exe.ino())]);
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
    let first = 1_000u64;
    let count_first = std::rc::Rc::new(std::cell::Cell::new(0u32));
    {
        let count_first = count_first.clone();
        crate::discovery::identity::provider_metadata_read_test::observe(
            move |_| count_first.set(count_first.get() + 1),
            || engine.owned_tree_watch(Some(first)),
        );
    }
    assert!(
        count_first.get() > 4,
        "the first visit reads provider metadata (non-vacuous): {}",
        count_first.get()
    );
    let count_second = std::rc::Rc::new(std::cell::Cell::new(0u32));
    {
        let count_second = count_second.clone();
        crate::discovery::identity::provider_metadata_read_test::observe(
            move |_| count_second.set(count_second.get() + 1),
            || engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS)),
        );
    }
    assert!(
        count_second.get() > 0,
        "the getter-matched mapping is re-opened (not served from cache): {}",
        count_second.get()
    );
    assert!(
        count_second.get() < count_first.get(),
        "only the getter target re-opens (other mappings reuse): first={} second={}",
        count_first.get(),
        count_second.get()
    );
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    sleeper.close();
}
/// Pre-open consult gate: overlayfs (any mode) or 9p read-only mounts.
/// Every other filesystem keeps the open-first flow byte-identical;
/// 9p read-write stays out because a loose-cache client could serve
/// stale attributes under a matching key.
#[test]
fn preopen_consult_gate_admits_overlay_and_nine_p_read_only() {
    use crate::discovery::scan::{NINE_P_MAGIC, preopen_consult_eligible};
    use scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
    assert!(preopen_consult_eligible(Some(OVERLAYFS_SUPER_MAGIC), true));
    assert!(preopen_consult_eligible(Some(OVERLAYFS_SUPER_MAGIC), false));
    assert!(preopen_consult_eligible(Some(NINE_P_MAGIC), true));
    for (magic, read_only) in [
        (None, true),
        (None, false),
        (Some(NINE_P_MAGIC), false),
        (Some(0xef53), true),
        (Some(0xef53), false),
        (Some(0x6573_5546), true),
        (Some(0x6969), true),
        (Some(0x9123_683e), true),
    ] {
        assert!(
            !preopen_consult_eligible(magic, read_only),
            "gate rejects magic={magic:?} read_only={read_only}"
        );
    }
}
/// Pre-open entries expire after the TTL: a stale generation misses and
/// re-proves instead of serving old facts past a slow underlay.
#[test]
fn preopen_entry_expires_after_ttl() {
    use crate::discovery::scan::{PREOPEN_ENTRY_TTL_NS, preopen_entry_fresh};
    assert!(preopen_entry_fresh(1_000, 1_000));
    assert!(preopen_entry_fresh(1_000, 1_000 + PREOPEN_ENTRY_TTL_NS));
    assert!(!preopen_entry_fresh(
        1_000,
        1_000 + PREOPEN_ENTRY_TTL_NS + 1
    ));
    // A backwards clock reads fresh (saturating age zero); the monotonic
    // source never goes backwards, and a failed read misses outright.
    assert!(preopen_entry_fresh(2_000, 1_000));
}
/// Pre-open keys never cross mount namespaces: the same file examined
/// from two namespaces binds two entries, so a bind-mounted alias can
/// never serve another namespace's facts.
#[test]
fn preopen_key_separates_mount_namespaces() {
    use crate::discovery::scan::PreopenFileKey;
    use crate::process::MountNamespaceId;
    use scopekit_procfs::maps::Device;
    let dir = tempfile::tempdir().expect("key dir");
    let file = dir.path().join("lib.so");
    std::fs::write(&file, b"fake library bytes").expect("write fake library");
    let metadata = std::fs::metadata(&file).expect("stat fake library");
    let device = Device { major: 8, minor: 1 };
    let left = PreopenFileKey::for_target(
        MountNamespaceId {
            device: 1,
            inode: 2,
        },
        device,
        3,
        &metadata,
    );
    let right = PreopenFileKey::for_target(
        MountNamespaceId {
            device: 1,
            inode: 4,
        },
        device,
        3,
        &metadata,
    );
    assert_ne!(left, right, "different namespaces bind different keys");
    let again = PreopenFileKey::for_target(
        MountNamespaceId {
            device: 1,
            inode: 2,
        },
        device,
        3,
        &metadata,
    );
    assert_eq!(left, again, "same namespace and file bind one key");
}
/// The cheap repeat serves hits, not full examinations: the first visit
/// misses every group (cold cache) while the repeat over the unchanged
/// member hits all of them. The hit count is exact per group (the member
/// maps three files); the lookup step itself charges one work unit per
/// consult (per-pass work without a charge is an INV-2 finding class),
/// which the byte and hook twins observe as cheap-but-present.
#[test]
fn owned_tree_watch_repeat_counts_its_hits() {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let sleeper = ShWrappedSleep::spawn();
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
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(true));
    let first = 1_000u64;
    engine.owned_tree_watch(Some(first));
    assert_eq!(
        engine.budget.preopen_hits_for_test(),
        0,
        "the cold first visit misses every group"
    );
    engine.owned_tree_watch(Some(first + OWNED_WATCH_SCAN_MIN_NS));
    assert_eq!(
        engine.budget.preopen_hits_for_test(),
        3,
        "the unchanged repeat hits all three mappings"
    );
    crate::discovery::scan::FORCE_PREOPEN_FACTS_CONSULT.with(|force| force.set(false));
    sleeper.close();
}
