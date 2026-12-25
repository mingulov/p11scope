
/// Task 3.1b: a zero wall-time quantum stops the reconcile slice before its
/// first read — the whole slice defers explicitly and the cursor holds.
/// Package C: the polling rescan still runs on under its own tick quantum;
/// the reconcile quantum bounds maps reads, not deep scans.
#[test]
fn reconcile_quantum_zero_defers_the_whole_slice() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..3)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: Some(1),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    engine.scheduler.set_quantum_ns_for_test(0);
    // Pin the wall tick quantum: the counts below measure reconcile/polling
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    for _ in 0..3 {
        refresh_inventory_once(&mut engine);
    }
    assert_eq!(engine.scheduler.cursor_for_test(), None);
    // Package C: the maps slice defers (cursor holds, gap exact), but the
    // polling rescan runs on under its own tick quantum — the reconcile
    // quantum bounds maps reads, not deep scans. The one retained
    // exploratory view polls its standard pre- plus post-retirement pair.
    // (Mandated semantic change: the reconcile tick used to charge nothing
    // at all under a zero quantum.)
    let scans_before = engine.turnover.deep_scans;
    let polls_before = engine.turnover.polling_rescans_queued;
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.turnover.deep_scans - scans_before,
        2,
        "polling rescans proceed under the tick quantum"
    );
    assert_eq!(
        engine.turnover.polling_rescans_queued - polls_before,
        1,
        "the polling round runs"
    );
    // The round's rescan is fruitless (a provider-free sleep), so it
    // publishes nothing: neither the queuing nor a gained provider (F1).
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("for polling rescan")),
        "queuing the poll publishes no skip: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "a fruitless poll finds no provider to publish: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.scheduler.cursor_for_test(),
        None,
        "an unread slice advances nothing"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("covered 0 of 3 observed processes")
                && skip.reason.contains("deferred to the next sweep")
        }),
        "the deferred slice is explicit: {:?}",
        engine.publish.counters.object_skips
    );
    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// A zombie (exited but unreaped) newcomer refresh is silent like a reaped
/// exit: the view open fails, but the dead generation earns no
/// unreadable-member skip. Before the fix, reaped-only detection missed
/// zombies on the refresh path too.
#[test]
fn refresh_newcomer_zombie_is_silent_like_a_reaped_exit() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..3)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    for pid in &pids {
        wait_sleep_child_parked(*pid);
    }
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids[..2].iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    // Pin the wall tick quantum: the pins below measure newcomer tick
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 2, "two members are retained");
    // The third member arrives already dead but unreaped: a zombie newcomer.
    children.0[2].kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !process::main_thread_finished(pids[2]) {
        assert!(
            std::time::Instant::now() < deadline,
            "SIGKILLed child did not become an unreaped zombie"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    assert!(
        engine.request_refresh(pids[2], None),
        "the zombie newcomer queues"
    );
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == UNREADABLE_MEMBER_SUBJECT && skip.reason == UNREADABLE_MEMBER_REASON
        }),
        "a zombie newcomer earns silence, not an unreadable-member skip: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Task 3.1b: event-driven refresh requests survive allocation exhaustion.
/// Three retained views under a cap of two leave no free slot, and two
/// further members arrive with queued lifecycle refreshes: an ordinary pass
/// admits nothing, keeps both queued requests for a later pass, and
/// publishes the standard capacity skip instead of dropping the work.
#[test]
fn refresh_requests_survive_allocation_exhaustion() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..5)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let mut pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    pids.sort_unstable();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids[..3].iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    // Pin the wall tick quantum: the counts below measure allocation/cap
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 3, "three members are retained");
    // Two further members arrive; the cap drops below the retained count.
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    engine.turnover.max_scan_pids = 2;
    // Queue event-driven refreshes for the two unknown members.
    engine.request_refresh(pids[3], None);
    engine.request_refresh(pids[4], None);

    refresh_inventory_once(&mut engine);

    assert!(
        engine.refresh_queue.contains_key(&pids[3]) && engine.refresh_queue.contains_key(&pids[4]),
        "exhaustion retains the queued work: {:?}",
        engine.refresh_queue
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                .contains("capture process-view capacity 2 was exhausted")
        }),
        "exhaustion publishes the standard skip: {:?}",
        engine.publish.counters.object_skips
    );
    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Task 3 (cgroup-256 A2): with an exhausted view-ID space, allocation
/// failure degrades to evidence, never fatal. Two members admitted at cap
/// two, then a third member arrives: the ordinary tick returns `Ok`, keeps
/// the admitted views, and defers the newcomer with an exact gap (rotation
/// only fills free slots, so no allocation is attempted); a queued
/// lifecycle refresh for the newcomer then attempts admission, exhausts,
/// and publishes the standard skip naming the effective value. (The
/// initial-scan path is unreachable post-Task-2 — fresh engine plus a
/// matching ceiling — so the refresh tick carries the behavioral coverage;
/// the shape test below pins the defensive initial-scan sites.)
#[test]
fn id_exhaustion_publishes_skip_instead_of_failing() {
    let children: Vec<_> = (0..2)
        .map(|_| ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600")))
        .collect();
    let mut pids: Vec<_> = children.iter().map(|child| child.pid()).collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: Some(2),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    // Readiness comes from the guard constructor (each child parked
    // before the vec holds it); identical sleep groups keep selection
    // deterministic.

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    // Pin the wall tick quantum: the counts below measure admission/cap
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 2, "both members admitted at cap two");
    let admitted: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();

    // A third member arrives after admission with no lifecycle event: the
    // ordinary tick keeps the admitted views and defers the newcomer with
    // an exact gap instead of attempting an allocation it cannot fill.
    // Cadence 2: the exhaustion scenario below runs on pass 1 (ordinary),
    // so the refresh queues before the first tick; pass 2 reconciles and
    // would admit via eviction instead of exhausting.
    let newcomer = std::process::id();
    pids.push(newcomer);
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    engine.request_refresh(newcomer, None);
    refresh_inventory_once(&mut engine);

    // The queued lifecycle refresh attempts admission on the same
    // ordinary tick and exhausts: the standard skip names the effective
    // value, the request stays queued for a later pass, and nothing is
    // displaced. (A queued request attempts instead of deferring, so the
    // arrival-without-request (3 processes / 1 deferred) gap this tick
    // used to assert first is gone here; the same gap formatter stays
    // pinned with (5 processes / 3 deferred) counts by
    // retained_views_survive_ordinary_rotation_passes.)
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(kept, admitted, "exhaustion keeps the admitted views");
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "process view"
                && skip.reason
                    == "capture process-view capacity 2 was exhausted; remaining generations were not scanned"
        }),
        "exhaustion publishes the standard skip with the effective value: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&newcomer),
        "exhaustion retains the queued refresh: {:?}",
        engine.refresh_queue
    );
}

/// Task 3 (cgroup-256 A2): `discover_plan` must not fatally propagate
/// view-ID allocation failure. The two `?` sites are defensive (unreachable
/// post-Task-2: fresh engine, matching ceiling); this pins them as
/// skip+break so a future ceiling drift degrades instead of killing the
/// capture.
#[test]
fn discover_plan_has_no_fatal_allocation() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let plan = source
        .split_once("fn discover_plan(")
        .unwrap()
        .1
        .split_once("fn build_current_plan(")
        .unwrap()
        .0;
    assert!(
        !plan.contains("allocate_view_id()?"),
        "discover_plan must degrade allocation failure to a skip, not `?`"
    );
    assert!(
        !plan.contains("retain_view_id(view.id())?"),
        "discover_plan must degrade retain failure to a skip, not `?`"
    );
}

/// Task 9.2b defect D, second half. A discovery record can only be resolved
/// against the address space it came from, and a `--cgroup` capture's
/// forked children make their calls and exit while their records are still
/// queued. Every one of those then fails resolution with "process
/// generation changed before target access" and publishes one public
/// `discovery unavailable` — for the ordinary end of a process whose calls
/// the attached probes already counted exactly.
#[test]
fn a_record_from_a_proven_exited_generation_is_not_a_discovery_loss() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, context) = Engine::retiring_loader_context(pid);
    // A cgroup capture continues when one member exits; the record its
    // exited member already queued is what this is about.
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    engine.inputs.scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    engine.retire.retirement_intents.clear();
    child.close();

    // A loader record whose context is fine but whose address space is
    // gone: resolution reads `/proc/<pid>/maps` behind the retained pin.
    let mut session = ScriptedSession::with_records([], 1);
    apply_ordinary_batch(
        &mut engine,
        &mut session,
        vec![loader_record_for(context, pid)],
    )
    .expect("an ordinary batch carrying one unresolvable record");

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .all(|skip| skip.subject != "live discovery record"),
        "a generation the retained pin proves ended is not a lost one: {skips:?}"
    );
}

/// Task 9.2b defect E, first half. An `ExecRefresh` *keeps* its view: the
/// refresh rescans that same live generation. Queuing it for the
/// conservative retirement replay drops the view's pins, so the same
/// provider is re-pinned under a fresh `PinnedObjectId`, a second full slot
/// set is allocated for targets that already have one, and `additions
/// allowed` is cleared so the replacement never attaches — 136 slots for a
/// 68-entry table, and probes that count nothing.
#[test]
fn an_exec_refresh_never_queues_its_live_view_for_conservative_retirement() {
    let (mut engine, module, object, _) = engine_with_overlay(7);
    let pid = std::process::id();
    engine.inputs.scope = Scope::Pid(pid);
    engine
        .view_table.views
        .push(ProcessView::open(module.view, pid).unwrap());
    engine.view_table.ids.set_next(module.view.get() + 1);
    engine
        .retire.retirement_intents
        .insert(module.view, RetirementCause::ExecRefresh);
    assert_eq!(engine.publish.plan.slots.len(), 1);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let mut session = ScriptedSession::with_records([], 0);

    // This overlay names a synthetic provider absent from the process maps.
    // Check retirement before the owed inventory rescan can remove it; the
    // native provider fixture separately checks that rescan and reattachment.
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("an ordinary retirement record pass");

    assert!(
        engine
            .view_table.views
            .iter()
            .any(|retained| retained.id() == module.view),
        "an exec refresh keeps its process view"
    );
    assert!(
        engine.publish.pinned.summary(object).is_some(),
        "a retained view keeps its pins; re-pinning the same object under a \
             fresh ID allocates a second slot set for targets that already have one"
    );
    assert_eq!(engine.publish.plan.modules.len(), 1);
    assert!(
        engine.retire.pending_retirements.is_empty(),
        "the retained view must never enter conservative retirement replay"
    );
    assert!(engine.refresh_queue.contains_key(&pid));
}

/// Task 9.2b defect E, second half, in the *capture* path this time.
/// `fix1` taught `queue_retirement` that the retained original pin, not
/// `still_the_same()`, decides whether a generation was lost or merely
/// ended. `refresh_inventory` asks a weaker question — whether an
/// `ExpectedRemoval` intent was already *recorded* — so a `run` child that
/// exits before its `LEADER_EXIT` record is drained fails the whole
/// capture with "the named process generation changed during capture".
#[test]
fn a_capture_refresh_ends_on_a_proven_exit_instead_of_failing() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(1);
    child.close();

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let outcome = engine.refresh_inventory(
        &mut session,
        &mut true,
        &mut Vec::new(),
        &mut PendingViewRetirements::new(),
        &mut *collect,
        &mut PauseClosure::new(true),
        &mut tick_now,
    );

    assert!(
        outcome.is_ok(),
        "a proven exit ends the capture, it does not discard it: {:?}",
        outcome.err()
    );
    assert!(engine.expected_target_exit());
}

/// Real child, /proc reads, offline table acquisition, inventory reconciliation,
/// and publication. Only the BPF/link adapter is substituted. The child cannot
/// load or exit until the test acknowledges the preceding engine operation.
pub(crate) struct DiscoveryLifecycleFixture {
    _dir: tempfile::TempDir,
    provider: PathBuf,
    manifest: PathBuf,
    child: SystemScopeChildGuard,
    output: std::process::ChildStdout,
    pidfd: std::os::fd::OwnedFd,
}

// An explicit ignored entrypoint keeps the offline helper in a fresh exec image
// even when only `cargo test --lib` was built. It is not a separate passing test.
#[test]
#[ignore = "private manifest helper; invoked by DiscoveryLifecycleFixture"]
fn lifecycle_manifest_helper_entrypoint() {
    let provider = std::env::var_os("P11SCOPE_TEST_DISCOVERY_PROVIDER")
        .expect("the fixture supplies its owned provider");
    let output = std::env::var_os("P11SCOPE_TEST_DISCOVERY_MANIFEST")
        .expect("the fixture supplies its manifest output");
    let manifest = p11scope_discover::discover::discover(Path::new(&provider))
        .expect("the real offline helper acquires the fixture's table");
    std::fs::write(output, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

/// CPU time (user + system, in clock ticks) one process has consumed, or
/// `None` when its `/proc` stat cannot be read or parsed.
fn manifest_helper_cpu_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The comm field is parenthesized and may contain spaces; every field
    // after the final ')' is positional from overall field 3 (state), so
    // utime/stime (fields 14/15) sit at indexes 11/12 of the remainder.
    let after_comm = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    utime.checked_add(stime)
}

fn manifest_helper_cpu_cap_ticks(cpu_seconds: u64) -> u64 {
    // SAFETY: sysconf with a valid name returns the tick rate or -1.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let ticks = u64::try_from(ticks).unwrap_or(100).max(1);
    cpu_seconds.saturating_mul(ticks)
}

/// Wait for the manifest helper behind `pidfd` to exit. The bound is a
/// progress witness, not a wall clock: the helper does bounded offline
/// work, but on a contended host it can be starved of CPU and paging for
/// long wall-clock stretches while still advancing. The wait fails only
/// when the helper consumes no CPU for a whole `stall_limit`, or when it
/// burns more than `cpu_tick_cap` ticks without finishing (a busy hang).
fn wait_manifest_helper_exit(
    pidfd: &std::os::fd::OwnedFd,
    pid: u32,
    stall_limit: std::time::Duration,
    cpu_tick_cap: u64,
) -> bool {
    use std::os::fd::AsRawFd as _;
    let slice = std::time::Duration::from_millis(250);
    let first_cpu = manifest_helper_cpu_ticks(pid);
    let mut last_cpu = first_cpu;
    let mut stalled_since = std::time::Instant::now();
    loop {
        match system_scope_poll_fd(pidfd.as_raw_fd(), slice) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(_) => return false,
        }
        let cpu = manifest_helper_cpu_ticks(pid);
        if cpu != last_cpu {
            last_cpu = cpu;
            stalled_since = std::time::Instant::now();
        }
        if let (Some(cpu), Some(first)) = (cpu, first_cpu)
            && cpu.saturating_sub(first) > cpu_tick_cap
        {
            return false;
        }
        if stalled_since.elapsed() >= stall_limit {
            return false;
        }
    }
}

#[test]
fn manifest_helper_wait_fails_a_stalled_child() {
    let mut guard = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("spawn the stalled child"),
    );
    let pidfd = DiscoveryLifecycleFixture::child_pidfd(&guard);
    let started = std::time::Instant::now();
    assert!(
        !wait_manifest_helper_exit(
            &pidfd,
            guard.pid(),
            std::time::Duration::from_millis(300),
            u64::MAX,
        ),
        "a child making no CPU progress must fail the stall bound"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the stall bound fires long before the child would exit"
    );
    guard.reap().unwrap();
}

#[test]
fn manifest_helper_wait_accepts_a_progressing_child_past_the_stall_limit() {
    let mut guard = SystemScopeChildGuard::new(
        std::process::Command::new("sh")
            .args(["-c", "i=0; while [ $i -lt 3000000 ]; do i=$((i + 1)); done"])
            .die_with_parent()
            .spawn()
            .expect("spawn the progressing child"),
    );
    let pidfd = DiscoveryLifecycleFixture::child_pidfd(&guard);
    let started = std::time::Instant::now();
    // Scheduling assumption: the busy child must accrue a CPU tick within 300 ms; a longer deschedule would fail this twin spuriously.
    assert!(
        wait_manifest_helper_exit(
            &pidfd,
            guard.pid(),
            std::time::Duration::from_millis(300),
            u64::MAX,
        ),
        "a child burning CPU toward exit must outlive the stall limit"
    );
    assert!(
        started.elapsed() > std::time::Duration::from_millis(300),
        "the progressing child really outlived the stall limit"
    );
    let status = guard.child.wait().expect("reap the progressing child");
    guard.live = false;
    assert!(status.success());
}

#[test]
fn manifest_helper_wait_caps_total_cpu() {
    let mut guard = SystemScopeChildGuard::new(
        std::process::Command::new("sh")
            .args(["-c", "i=0; while [ $i -lt 3000000 ]; do i=$((i + 1)); done"])
            .die_with_parent()
            .spawn()
            .expect("spawn the busy child"),
    );
    let pidfd = DiscoveryLifecycleFixture::child_pidfd(&guard);
    assert!(
        !wait_manifest_helper_exit(&pidfd, guard.pid(), std::time::Duration::from_secs(60), 1,),
        "a busy hang must stop at the CPU cap, not progress forever"
    );
    guard.reap().unwrap();
}
