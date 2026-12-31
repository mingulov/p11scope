
#[test]
fn live_transport_failure_applies_prefix_and_gaps_instead_of_aborting() {
    // Never-stop: a dequeue transport error mid-frame applies the pulled
    // prefix, records a transport gap, and continues to the next tick.
    // RED: currently Err, dropping the prefix.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(2));
    session
        .dequeues
        .push_back(Err(anyhow::anyhow!("scripted transport failure")));
    engine
        .drain_discovery_shallow_from(&mut session, false)
        .expect("transport failure gaps, not aborts");
    assert_eq!(engine.intake.malformed_discovery, 2);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.starts_with(DISCOVERY_TRANSPORT_UNAVAILABLE)),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

#[test]
fn live_clean_prefix_applies_without_transport_gap() {
    // Healthy twin: a clean prefix applies with no transport gap.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(2));
    engine
        .drain_discovery_shallow_from(&mut session, false)
        .expect("clean prefix applies");
    assert_eq!(engine.intake.malformed_discovery, 2);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.starts_with(DISCOVERY_TRANSPORT_UNAVAILABLE)),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Opus review Probe A helper (scratch export, ported): one inventory tick
/// whose deep-scan clock permits exactly `permits` admission attempts.
fn opus_probe_refresh_with_permits(engine: &mut Engine, permits: usize) {
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let polls = std::cell::Cell::new(0usize);
    let mut tick_now = || {
        let n = polls.get();
        polls.set(n + 1);
        if n <= permits {
            Some(1_000_000u64)
        } else {
            Some(u64::MAX / 2)
        }
    };
    engine
        .refresh_inventory(
            &mut session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("an inventory refresh over a cgroup scope");
}

/// Opus Probe A (quantum, 2 attempts/tick): free slots, one marked backlog
/// pid, each tick brings as many first-seen pids as the tick quantum lets
/// attempt. The marked backlog must admit within the flood, not after it.
#[test]
fn newcomer_flood_does_not_starve_marked_backlog_two_attempts() {
    const TICKS: usize = 6;
    const PER_TICK: usize = 2;
    let guards = e06_spawn_sleeps(2 + TICKS * PER_TICK);
    let mut pids: Vec<u32> = guards.iter().map(|guard| guard.pid()).collect();
    pids.sort_unstable();
    let (initial, backlog) = (pids[0], pids[1]);
    let fresh: Vec<u32> = pids[2..].to_vec();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[initial]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);

    let mut listing = vec![initial, backlog];
    e06_write_listing(scope_dir.path(), &listing);
    opus_probe_refresh_with_permits(&mut engine, 0);
    assert!(!engine.view_table.views.iter().any(|view| view.pid() == backlog));
    assert!(
        engine.unseen.first_seen(backlog).is_some(),
        "the deferred pid is marked"
    );

    let mut first_admitted = None;
    for tick in 0..TICKS {
        listing.extend_from_slice(&fresh[tick * PER_TICK..(tick + 1) * PER_TICK]);
        e06_write_listing(scope_dir.path(), &listing);
        opus_probe_refresh_with_permits(&mut engine, PER_TICK);
        if first_admitted.is_none() && engine.view_table.views.iter().any(|view| view.pid() == backlog) {
            first_admitted = Some(tick + 1);
        }
    }
    let views_before_quiet = engine.view_table.views.len();
    opus_probe_refresh_with_permits(&mut engine, PER_TICK);
    let admitted_when_quiet = engine.view_table.views.iter().any(|view| view.pid() == backlog);
    eprintln!(
        "OPUS-PROBE-A ticks={TICKS} per_tick={PER_TICK} backlog_first_admitted_tick={first_admitted:?} views_after_flood={views_before_quiet} admitted_once_flood_stops={admitted_when_quiet}"
    );
    assert_eq!(
        first_admitted,
        Some(1),
        "the marked backlog pid admits on the first flooded tick at 2 attempts/tick"
    );
}

/// Opus Probe A at 1 attempt/tick: one newcomer per tick must not starve
/// the marked backlog; the backlog-owed flag alternates the lead so the
/// backlog admits within the flood. Each served admission owes one prompt
/// re-verify, which spends the single attempt on its tick and moves the
/// backlog one tick out — a bounded delay, not starvation.
#[test]
fn newcomer_flood_does_not_starve_marked_backlog_one_attempt() {
    const TICKS: usize = 6;
    const PER_TICK: usize = 1;
    let guards = e06_spawn_sleeps(2 + TICKS * PER_TICK);
    let mut pids: Vec<u32> = guards.iter().map(|guard| guard.pid()).collect();
    pids.sort_unstable();
    let (initial, backlog) = (pids[0], pids[1]);
    let fresh: Vec<u32> = pids[2..].to_vec();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[initial]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);

    let mut listing = vec![initial, backlog];
    e06_write_listing(scope_dir.path(), &listing);
    opus_probe_refresh_with_permits(&mut engine, 0);
    assert!(!engine.view_table.views.iter().any(|view| view.pid() == backlog));
    assert!(
        engine.unseen.first_seen(backlog).is_some(),
        "the deferred pid is marked"
    );

    let mut first_admitted = None;
    for tick in 0..TICKS {
        listing.extend_from_slice(&fresh[tick * PER_TICK..(tick + 1) * PER_TICK]);
        e06_write_listing(scope_dir.path(), &listing);
        opus_probe_refresh_with_permits(&mut engine, PER_TICK);
        if first_admitted.is_none() && engine.view_table.views.iter().any(|view| view.pid() == backlog) {
            first_admitted = Some(tick + 1);
        }
    }
    eprintln!("OPUS-PROBE-A-1 ticks={TICKS} backlog_first_admitted_tick={first_admitted:?}");
    assert_eq!(
        first_admitted,
        Some(3),
        "the marked backlog pid admits on the third flooded tick at 1 attempt/tick"
    );
}

/// Finding 3: newcomer classification ignores timing marks. A truly new pid
/// (absent from the previous enumeration) admits first even when it carries
/// a stale arrival mark (e.g. a pressure pass marked it); marks are timing
/// evidence only.
#[test]
fn truly_new_pid_with_stale_mark_still_admits_first() {
    let guards = e06_spawn_sleeps(3);
    let mut pids: Vec<u32> = guards.iter().map(|guard| guard.pid()).collect();
    pids.sort_unstable();
    let (initial, backlog, newcomer) = (pids[0], pids[1], pids[2]);
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[initial]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);

    e06_write_listing(scope_dir.path(), &[initial, backlog]);
    opus_probe_refresh_with_permits(&mut engine, 0);
    assert!(!engine.view_table.views.iter().any(|view| view.pid() == backlog));
    assert!(
        engine.unseen.first_seen(backlog).is_some(),
        "the deferred pid is marked backlog"
    );

    e06_write_listing(scope_dir.path(), &[initial, backlog, newcomer]);
    // Simulate a stale mark (e.g. a pressure service pass marked the truly
    // new pid): classification must still see it as a newcomer.
    engine.unseen.arrived(newcomer, None, None);
    opus_probe_refresh_with_permits(&mut engine, 1);
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        kept.contains(&newcomer),
        "the truly new pid admits first despite its stale mark: {kept:?}"
    );
    assert!(
        !kept.contains(&backlog),
        "the marked backlog waits another tick: {kept:?}"
    );
}

/// Scarce ticks admit pending newcomers first: at a full view cap with
/// no evictable view, a pid requested after the previous tick started
/// (fresh pending) completes its probationary probe ahead of an older
/// pending pid, which still completes on the next tick. The fresh pid
/// has the HIGHER pid, so pid order alone would serve it last.
#[test]
fn scarce_tick_serves_fresh_pending_newcomer_before_older_backlog() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-fresh");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    let mut sleeps = e06_spawn_sleeps(2);
    sleeps.sort_by_key(SystemScopeChildGuard::pid);
    let older_pid = sleeps[0].pid();
    let fresh_pid = sleeps[1].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(1));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    // The retained view owns its provider, so no eviction can free a
    // slot: pending newcomers complete viewless (Lane-A P3) in window
    // order, one per truncated tick.
    assert!(
        engine
            .find_evictable_victim_for_selected(fresh_pid)
            .is_none(),
        "no victim: the retained view owns its provider"
    );
    let mut listing = vec![owner_pid, older_pid, fresh_pid];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(older_pid, Some(100)));
    assert!(engine.request_refresh(fresh_pid, Some(200)));
    // Stage the previous tick at 150: the older request (100) reads as
    // backlog, the fresh one (200) as a newcomer.
    engine.scheduler.begin_deep_scan_tick(Some(150));
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&fresh_pid),
        "the fresh pending newcomer completes first"
    );
    assert!(
        engine.refresh_queue.contains_key(&older_pid),
        "the older backlog pid waits another tick"
    );
    assert_eq!(
        engine.turnover.probationary_completions, 1,
        "exactly one viewless completion on the truncated tick"
    );
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&older_pid),
        "the older backlog pid completes next"
    );
    assert_eq!(engine.turnover.probationary_completions, 2);
}

/// A fresh pending newcomer that was windowed but never attempted (the
/// tick quantum expired first) keeps its fresh priority on the next tick:
/// freshness-by-arrival alone demotes it to backlog behind every older
/// waiter, which on a busy host delays a late provider by the whole queue.
/// Tick 1 windows the fresh pid with zero permits (no attempt); tick 2
/// must still serve it ahead of the older lower backlog pid.
#[test]
fn scarce_tick_keeps_unattempted_fresh_newcomer_ahead_of_backlog() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-fresh-kept");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    let mut sleeps = e06_spawn_sleeps(2);
    sleeps.sort_by_key(SystemScopeChildGuard::pid);
    let older_pid = sleeps[0].pid();
    let fresh_pid = sleeps[1].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(1));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    let mut listing = vec![owner_pid, older_pid, fresh_pid];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(older_pid, Some(100)));
    assert!(engine.request_refresh(fresh_pid, Some(200)));
    engine.scheduler.begin_deep_scan_tick(Some(150));
    // Tick 1: zero permits — the window opens (fresh classified) but the
    // quantum expires before any attempt, so both stay queued.
    opus_probe_refresh_with_permits(&mut engine, 0);
    assert!(
        engine.refresh_queue.contains_key(&fresh_pid),
        "the fresh newcomer was not attempted on tick 1"
    );
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Tick 2: one permit. Arrival-freshness has expired for both pids, but
    // the unattempted fresh pid still completes first.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&fresh_pid),
        "the unattempted fresh newcomer keeps priority and completes first"
    );
    assert!(
        engine.refresh_queue.contains_key(&older_pid),
        "the older backlog pid waits another tick"
    );
    assert_eq!(engine.turnover.probationary_completions, 1);
}

/// At view capacity, a provider-free attempt must not consume the last
/// free slot while another newcomer still waits in the same window: a
/// complete scan proving provider-freedom completes the request
/// without a view (the probationary outcome), so the freed slot
/// reaches the waiting provider pid in the same tick instead of
/// refilling with an ambient process that merely attempted first.
#[test]
fn scarce_tick_provider_free_attempt_does_not_consume_last_slot() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-slot-proven");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    // Spawned before the second loaded pid so it sorts (and attempts)
    // first in the admission window.
    let sleeps = e06_spawn_sleeps(1);
    let sleep_pid = sleeps[0].pid();
    let loaded2 = system_scope_spawn_loaded(&driver, &provider);
    let provider_pid = loaded2.pid();
    assert!(
        sleep_pid < provider_pid,
        "the provider-free pid must attempt first"
    );
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(2));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1, "one free slot below the cap");
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    let mut listing = vec![owner_pid, sleep_pid, provider_pid];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    // The provider pid is backlog; the provider-free sleep is fresh, so
    // the sleep attempts first and would take the last slot today.
    assert!(engine.request_refresh(provider_pid, Some(100)));
    assert!(engine.request_refresh(sleep_pid, Some(200)));
    engine.scheduler.begin_deep_scan_tick(Some(150));
    opus_probe_refresh_with_permits(&mut engine, 4);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == provider_pid),
        "the waiting provider pid takes the last slot in the same tick"
    );
    assert!(
        !engine.view_table.views.iter().any(|view| view.pid() == sleep_pid),
        "the provider-free attempt consumed no view slot"
    );
    assert_eq!(engine.turnover.probationary_completions, 1);
    assert!(!engine.refresh_queue.contains_key(&sleep_pid));
    assert!(!engine.refresh_queue.contains_key(&provider_pid));
}

/// Kept-fresh priority is one extra tick only: a fresh pid deferred
/// unattempted on two consecutive scarce ticks demotes to backlog on
/// the third, so the older backlog pid completes ahead of it. Without
/// consumption provenance the flag re-arms itself every tick and the
/// fresh pid would still win tick 3.
#[test]
fn scarce_tick_demotes_fresh_newcomer_after_one_carry_over_tick() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "scarce-fresh-spent");
    let driver = system_scope_build_driver(dir.path());
    let loaded = system_scope_spawn_loaded(&driver, &provider);
    let owner_pid = loaded.pid();
    let mut sleeps = e06_spawn_sleeps(2);
    sleeps.sort_by_key(SystemScopeChildGuard::pid);
    let older_pid = sleeps[0].pid();
    let fresh_pid = sleeps[1].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[owner_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider], Some(1));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    let mut listing = vec![owner_pid, older_pid, fresh_pid];
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(older_pid, Some(100)));
    assert!(engine.request_refresh(fresh_pid, Some(200)));
    engine.scheduler.begin_deep_scan_tick(Some(150));
    // Tick 1 (arrival-fresh, zero permits) and tick 2 (carry-over tick,
    // zero permits): nobody is attempted, nobody completes.
    opus_probe_refresh_with_permits(&mut engine, 0);
    opus_probe_refresh_with_permits(&mut engine, 0);
    assert_eq!(engine.turnover.probationary_completions, 0);
    // Tick 3: the carry-over is spent, so the older backlog pid wins.
    opus_probe_refresh_with_permits(&mut engine, 1);
    assert!(
        !engine.refresh_queue.contains_key(&older_pid),
        "the older backlog pid completes first after the carry-over expires"
    );
    assert!(
        engine.refresh_queue.contains_key(&fresh_pid),
        "the twice-deferred fresh pid demoted to backlog"
    );
    assert_eq!(engine.turnover.probationary_completions, 1);
}

/// Backlog rotation passes a persistently failing low pid: three backlog
/// pids (all deferred unattempted on their arrival tick), the lowest one
/// persistently unreadable, one attempt per tick. The third pid keeps the
/// every-attempt-recorded-as-newcomer kill past the failed-newcomer sink:
/// with a frozen backlog cursor the first two pids cycle forever while
/// the third never admits. A shared newcomer/backlog cursor strands both
/// followers behind the failing pid instead. Four one-permit ticks: the
/// third is the fourth under-cap tick, whose polling round spends the
/// permit on a retained rescan, so the last follower admits on the fourth.
#[test]
fn opus_r3_backlog_rotation_passes_failing_low_pid() {
    let first = e06_spawn_sleeps(1);
    let first_pid = first[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[first_pid]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).unwrap();
    engine.scheduler.set_tick_quantum_ns_for_test(1_000);
    let mut more = e06_spawn_sleeps(3);
    more.sort_by_key(SystemScopeChildGuard::pid);
    let failed_pid = more[0].pid();
    let mid_pid = more[1].pid();
    let later_pid = more[2].pid();
    more[0].reap().expect("reap the owned failed candidate");
    e06_write_listing(
        scope_dir.path(),
        &[first_pid, failed_pid, mid_pid, later_pid],
    );
    opus_probe_refresh_with_permits(&mut engine, 0);
    assert_eq!(engine.view_table.views.len(), 1);
    opus_probe_refresh_with_permits(&mut engine, 1);
    let after1 = engine.view_table.views.len();
    opus_probe_refresh_with_permits(&mut engine, 1);
    let after2 = engine.view_table.views.len();
    opus_probe_refresh_with_permits(&mut engine, 1);
    let after3 = engine.view_table.views.len();
    assert_eq!(
        after3, 2,
        "the fourth under-cap tick spends its permit on polling rescans"
    );
    assert!(
        engine.turnover.polling_rescans_queued > 0,
        "the third one-permit tick ran the polling round"
    );
    opus_probe_refresh_with_permits(&mut engine, 1);
    let kept: BTreeSet<u32> = engine.view_table.views.iter().map(ProcessView::pid).collect();
    eprintln!(
        "OPUS-M16K after_tick1_views={after1} after_tick2_views={after2} after_tick3_views={after3} kept={kept:?} later={later_pid}"
    );
    assert!(
        kept.contains(&mid_pid),
        "the backlog rotation advances past the failing pid"
    );
    assert!(
        kept.contains(&later_pid),
        "the backlog rotation passes the failing pid"
    );
}

fn opus_probe_view_pids(engine: &Engine) -> std::collections::BTreeSet<u32> {
    engine.view_table.views.iter().map(|view| view.pid()).collect()
}

/// First existing path among candidates, in order: the static-sleeper
/// probe takes the first installed busybox and reports none when no
/// candidate exists.
fn opus_first_existing(candidates: &[&Path]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|path| path.is_file())
        .map(|path| path.to_path_buf())
}

/// Builds the static-sleeper fallback: the raw-syscall fixture compiled
/// `gcc -static -nostdlib -fno-stack-protector` (no libc to link, no
/// stack guard to provide), for hosts without busybox. Panics with a
/// named reason when the build fails.
fn opus_build_static_sleeper(dir: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/opus-static-sleeper.c");
    let out = dir.join("opus-static-sleeper");
    let status = std::process::Command::new("gcc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fno-stack-protector",
            "-static",
            "-nostdlib",
            "-o",
        ])
        .arg(&out)
        .arg(&source)
        .status();
    match status {
        Ok(status) if status.success() => out,
        Ok(status) => panic!(
            "opus B4 static sleeper unavailable: no busybox at /usr/bin/busybox or /bin/busybox and the gcc static fallback failed with {status}"
        ),
        Err(error) => panic!(
            "opus B4 static sleeper unavailable: no busybox at /usr/bin/busybox or /bin/busybox and gcc could not run: {error}"
        ),
    }
}

/// Static sleepers for the B4 waiter test: busybox where installed
/// (probed in a fixed location order — CI runners have none), else a
/// tiny gcc-built static sleeper. Returns the guards plus the fallback
/// build directory when one was built (held so the binary outlives the
/// children). `P11SCOPE_OPUS_SLEEPER=fallback` forces the gcc path.
/// Panics with a named reason when neither backend exists.
fn opus_spawn_static_sleeps(
    count: usize,
) -> (Vec<SystemScopeChildGuard>, Option<tempfile::TempDir>) {
    let force_fallback =
        std::env::var("P11SCOPE_OPUS_SLEEPER").is_ok_and(|value| value == "fallback");
    let busybox = if force_fallback {
        None
    } else {
        opus_first_existing(&[Path::new("/usr/bin/busybox"), Path::new("/bin/busybox")])
    };
    let (program, args, hold): (PathBuf, &[&str], Option<tempfile::TempDir>) = match busybox {
        Some(path) => (path, &["sleep", "600"], None),
        None => {
            let dir = tempfile::tempdir().expect("a sleeper build directory");
            let sleeper = opus_build_static_sleeper(dir.path());
            (sleeper, &["600"], Some(dir))
        }
    };
    let guards: Vec<SystemScopeChildGuard> = (0..count)
        .map(|_| {
            SystemScopeChildGuard::new(
                std::process::Command::new(&program)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .die_with_parent()
                    .spawn()
                    .unwrap(),
            )
        })
        .collect();
    for guard in &guards {
        wait_sleep_child_parked(guard.pid());
    }
    (guards, hold)
}

/// The sleeper probe takes the first installed busybox in location
/// order, and reports none when no candidate exists.
#[test]
fn opus_sleeper_probe_takes_the_first_installed_busybox() {
    let dir = tempfile::tempdir().expect("a probe directory");
    let missing = dir.path().join("no-such-busybox");
    let present = dir.path().join("busybox");
    std::fs::write(&present, "x").expect("a fake busybox");
    assert_eq!(
        opus_first_existing(&[missing.as_path(), present.as_path()]),
        Some(present.clone())
    );
    assert_eq!(
        opus_first_existing(&[present.as_path(), missing.as_path()]),
        Some(present.clone())
    );
    assert_eq!(opus_first_existing(&[missing.as_path()]), None);
    assert_eq!(opus_first_existing(&[]), None);
}

/// The gcc static-sleeper fallback builds and runs: a raw-syscall binary
/// that sleeps its argv seconds with the binary itself as its exe.
#[test]
fn opus_static_sleeper_fallback_builds_and_sleeps() {
    let dir = tempfile::tempdir().expect("a sleeper build directory");
    let sleeper = opus_build_static_sleeper(dir.path());
    // Custody before readiness: the static sleeper is a 600 s child;
    // the guard owns it across the asserts below (a panic used to
    // strand it until the manual tail).
    let mut child = ParkedSleep::spawn_unparked(
        std::process::Command::new(&sleeper)
            .arg("600")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
    );
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(
        child
            .inner_mut()
            .try_wait()
            .expect("poll the sleeper")
            .is_none(),
        "the sleeper is still asleep after a second"
    );
    let exe = std::fs::read_link(format!("/proc/{}/exe", child.pid())).expect("the sleeper exe");
    assert_eq!(
        std::fs::canonicalize(&exe).expect("canonical exe"),
        std::fs::canonicalize(&sleeper).expect("canonical sleeper"),
        "the sleeper execed the fallback binary"
    );
    child.close();
}

/// Opus Probe B4: 200 static (ungrouped) sleeps over a 40-view cap, so a
/// 64-pid reconcile slice holds more unscanned pids than the eviction
/// budget. A marked provider-carrying waiter outside the slice must settle
/// within one sweep; eviction-freed slots reach pending waiters first, not
/// never-touched long-runners.
#[test]
fn reconcile_marked_waiter_vs_ungrouped_slice_settles_within_one_sweep() {
    let (sleeps, _sleeper_hold) = opus_spawn_static_sleeps(200);
    let mut sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    sleep_pids.sort_unstable();
    let cap = 40usize;
    let tag = "B4";
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "opus-waiter4");
    let driver = system_scope_build_driver(dir.path());
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![provider.clone()], Some(cap));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    for _ in 0..40 {
        if engine.view_table.views.len() >= cap {
            break;
        }
        refresh_inventory_once(&mut engine);
    }
    assert_eq!(engine.view_table.views.len(), cap, "rotation fills the cap");
    if engine.scheduler.over_cap_passes() % 2 == 1 {
        refresh_inventory_once(&mut engine);
        assert_eq!(engine.view_table.views.len(), cap);
    }
    let child = system_scope_spawn_loaded(&driver, &provider);
    let waiter = child.pid();
    let mut listing = sleep_pids.clone();
    listing.push(waiter);
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    assert!(engine.request_refresh(waiter, None), "the waiter queues");
    let park = *opus_probe_view_pids(&engine).iter().max().unwrap();
    engine.scheduler.advance_cursor(park);
    let sweeps0 = engine.scheduler.reconcile_sweeps_for_test();
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.scheduler.reconcile_sweeps_for_test(),
        sweeps0,
        "an ordinary pass"
    );
    assert!(!opus_probe_view_pids(&engine).contains(&waiter));
    let marked = engine.unseen.first_seen(waiter).is_some();
    let mut settled_after = None;
    for pass in 0..24 {
        let marks: std::collections::BTreeSet<u32> =
            engine.unseen.waiting().map(|(pid, _)| pid).collect();
        let before = opus_probe_view_pids(&engine);
        let evictions = engine.turnover.exploratory_evictions;
        let order = crate::discovery::scheduler::DiscoveryScheduler::rotated_after(
            &listing,
            engine.scheduler.cursor(),
        );
        let slice: Vec<u32> = order.into_iter().take(64).collect();
        let pool = slice
            .iter()
            .filter(|pid| !before.contains(pid) && !engine.scheduler.cooling_down(**pid))
            .count();
        let evictable = engine.exploratory_evictable_views().len();
        refresh_inventory_once(&mut engine);
        let after = opus_probe_view_pids(&engine);
        let added: Vec<u32> = after.difference(&before).copied().collect();
        let added_marked = added.iter().filter(|pid| marks.contains(pid)).count();
        eprintln!(
            "OPUS-PROBE-{tag} pass={pass} sweeps={} pre_evictable={evictable} pre_pool={pool} slice_has_waiter={} evicted={} added={} added_previously_marked={added_marked} waiter_view={}",
            engine.scheduler.reconcile_sweeps_for_test() - sweeps0,
            slice.contains(&waiter),
            engine.turnover.exploratory_evictions - evictions,
            added.len(),
            after.contains(&waiter)
        );
        if after.contains(&waiter) {
            settled_after = Some(engine.scheduler.reconcile_sweeps_for_test() - sweeps0);
            break;
        }
    }
    eprintln!(
        "OPUS-PROBE-{tag} waiter_marked_after_ordinary={marked} settled_after_sweeps={settled_after:?}"
    );
    assert_eq!(
        settled_after,
        Some(1),
        "the marked waiter settles within one sweep"
    );
}

/// OPUS r4 B4F: B4 with 20 fresh-classified waiters (requested after the
/// previous working tick started) against a 32-eviction reconcile. All
/// waiters must settle within one sweep: eviction-freed slots reach
/// pending waiters before never-touched slice candidates.
#[test]
fn opus_r4_b4_fresh_waiters_settle_within_one_sweep() {
    let (sleeps, _hold) = opus_spawn_static_sleeps(200);
    let mut sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    sleep_pids.sort_unstable();
    let cap = 40usize;
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], Some(cap));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    for _ in 0..40 {
        if engine.view_table.views.len() >= cap {
            break;
        }
        refresh_inventory_once(&mut engine);
    }
    assert_eq!(engine.view_table.views.len(), cap, "rotation fills the cap");
    if engine.scheduler.over_cap_passes() % 2 == 1 {
        refresh_inventory_once(&mut engine);
        assert_eq!(engine.view_table.views.len(), cap);
    }
    let (waiters_g, _hold2) = opus_spawn_static_sleeps(20);
    let waiters: Vec<u32> = waiters_g.iter().map(|guard| guard.pid()).collect();
    let mut listing = sleep_pids.clone();
    listing.extend(waiters.iter().copied());
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    let park = *opus_probe_view_pids(&engine).iter().max().unwrap();
    engine.scheduler.advance_cursor(park);
    let sweeps0 = engine.scheduler.reconcile_sweeps_for_test();
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.scheduler.reconcile_sweeps_for_test(),
        sweeps0,
        "an ordinary pass"
    );
    // A long-running capture has had a working tick before this one.
    engine
        .scheduler
        .begin_deep_scan_tick(crate::attach::monotonic_ns());
    for pid in &waiters {
        let had = engine.refresh_queue.get(pid).map(|r| r.first_seen_ns);
        assert!(engine.request_refresh(*pid, crate::attach::monotonic_ns()));
        eprintln!(
            "OPUS-B4F request pid={pid} existing={had:?} now_seen={:?}",
            engine.refresh_queue.get(pid).and_then(|r| r.first_seen_ns)
        );
    }
    let mut settled = 0usize;
    for pass in 0..24 {
        let evictions = engine.turnover.exploratory_evictions;
        refresh_inventory_once(&mut engine);
        let after = opus_probe_view_pids(&engine);
        settled = waiters.iter().filter(|pid| after.contains(pid)).count();
        let sweeps = engine.scheduler.reconcile_sweeps_for_test() - sweeps0;
        eprintln!(
            "OPUS-B4F pass={pass} sweeps={sweeps} evicted={} waiters_settled={settled}/20 views={}",
            engine.turnover.exploratory_evictions - evictions,
            after.len()
        );
        if sweeps >= 1 {
            break;
        }
    }
    assert_eq!(settled, 20, "every fresh waiter settles within one sweep");
}

/// OPUS r4 B4H: eviction budget 1, one fresh waiter requested right
/// before each reconcile pass (the ordinary pass between has no pending
/// work, so no window clears the owed flag). Each waiter must take its
/// sweep's only freed slot ahead of the never-touched slice candidate.
#[test]
fn opus_r4_b4_owed_lead_never_hands_the_freed_slot_to_rotation() {
    let (sleeps, _hold) = opus_spawn_static_sleeps(200);
    let mut sleep_pids: Vec<u32> = sleeps.iter().map(|guard| guard.pid()).collect();
    sleep_pids.sort_unstable();
    let cap = 40usize;
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &sleep_pids);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], Some(cap));
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    for _ in 0..40 {
        if engine.view_table.views.len() >= cap {
            break;
        }
        refresh_inventory_once(&mut engine);
    }
    assert_eq!(engine.view_table.views.len(), cap, "rotation fills the cap");
    engine.scheduler.set_max_evictions_for_test(1);
    engine
        .scheduler
        .begin_deep_scan_tick(crate::attach::monotonic_ns());
    let (waiters_g, _hold2) = opus_spawn_static_sleeps(3);
    let waiters: Vec<u32> = waiters_g.iter().map(|guard| guard.pid()).collect();
    let mut listing = sleep_pids.clone();
    for waiter in &waiters {
        listing.push(*waiter);
    }
    listing.sort_unstable();
    e06_write_listing(scope_dir.path(), &listing);
    let mut outcomes = Vec::new();
    for waiter in &waiters {
        // Advance to the pass before a reconcile (B4's parity rule).
        let mut guard = 0;
        while engine.scheduler.over_cap_passes().is_multiple_of(2) {
            refresh_inventory_once(&mut engine);
            guard += 1;
            assert!(guard < 8);
        }
        assert!(engine.request_refresh(*waiter, crate::attach::monotonic_ns()));
        let before = engine.scheduler.reconcile_sweeps_for_test();
        refresh_inventory_once(&mut engine);
        assert!(
            engine.scheduler.reconcile_sweeps_for_test() > before,
            "a reconcile pass"
        );
        let settled = opus_probe_view_pids(&engine).contains(waiter);
        eprintln!(
            "OPUS-B4H waiter={waiter} settled_in_its_sweep={settled} views={}",
            engine.view_table.views.len()
        );
        outcomes.push(settled);
    }
    assert!(
        outcomes.iter().all(|settled| *settled),
        "a fresh waiter lost the only freed slot: {outcomes:?}"
    );
}
