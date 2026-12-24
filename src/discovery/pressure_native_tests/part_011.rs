
/// Waits out an in-flight global native retirement through the
/// production backlog poll, only while one is actually pending, and
/// records the wait in `waits`. Returns this call's wait. A close that
/// never settles fails by name at [`SETTLE_DEADLINE`], with this tick's
/// and the accumulated waits: the wait is for the worker's actual close,
/// never a skipped check.
pub(crate) fn wait_for_global_retirement(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    waits: &mut RetirementWaits,
    tick: u32,
    what: &str,
) -> Duration {
    let start = Instant::now();
    let mut polls = 0u64;
    while engine.retire.pending_global_retirement.is_some() {
        let waited = start.elapsed();
        assert!(
            waited < SETTLE_DEADLINE,
            "{what}: the global native retirement did not settle within {SETTLE_DEADLINE:?} \
             (tick {tick}: {polls} polls over {waited:?}; total {} polls over {:?})",
            waits.polls + polls,
            waits.total + waited,
        );
        engine
            .service_backlog_quantum(session)
            .unwrap_or_else(|error| panic!("{what}: retirement poll failed: {error:#}"));
        polls += 1;
        if engine.retire.pending_global_retirement.is_some() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let waited = if polls == 0 {
        Duration::ZERO
    } else {
        start.elapsed()
    };
    waits.polls += polls;
    waits.total += waited;
    waited
}

/// Every arm attempt ended in one of two ways: its process has exactly one
/// loader context, or a failure names it. No context is left that belongs to
/// no held process, so an arm that was cut off left no half-made one behind.
fn assert_arms_are_whole(engine: &Engine, what: &str) {
    use crate::discovery::engine::ArmOutcomeKind;
    let minted = minted_ids(engine).len();
    let failed: Vec<_> = engine
        .arm_outcomes()
        .iter()
        .filter(|arm| {
            !matches!(
                arm.kind,
                ArmOutcomeKind::Changed | ArmOutcomeKind::NotArmable
            )
        })
        .collect();
    assert_eq!(
        engine.loader.loader_arms,
        (minted + failed.len()) as u64,
        "{what}: arm attempts are minted contexts and named failures: {failed:?}"
    );
    let armed = engine
        .view_table
        .views
        .iter()
        .filter(|view| !engine.loader_registry.ids_for_view(view.id()).is_empty())
        .count();
    assert_eq!(armed, minted, "{what}: one context for each armed process");
    assert_eq!(
        engine.loader_registry.allocated_contexts(),
        minted,
        "{what}: every context in use belongs to a held process"
    );
}

/// Drive the production cadence (shallow drains, periodic full frames,
/// one service quantum per tick) until every owned pid has settled, no
/// owned process waits for its arm and no pressure episode remains. Ambient
/// newcomers may come and go; they must never block owned settlement.
fn settle_live_episode(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: &BTreeSet<u32>,
    what: &str,
) -> SettleReport {
    settle_episode(engine, session, owned, what, LIVE_SETTLE_LIMITS)
}

/// [`settle_live_episode`] with its limits given. A failure carries the
/// curve of the wait, one point every five seconds.
fn settle_episode(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: &BTreeSet<u32>,
    what: &str,
    limits: SettleLimits,
) -> SettleReport {
    let start = Instant::now();
    let mut progress = SettleProgress::of(engine, owned);
    let mut moved_at = start;
    let mut curve = Vec::new();
    let mut curve_at = start;
    let mut longest_tick = Duration::ZERO;
    let mut last_tick = Instant::now();
    let mut report = SettleReport {
        ticks: 0,
        pending_high_water: 0,
        requested_high_water: 0,
        inter_drain_max: Duration::ZERO,
        wall: Duration::ZERO,
    };
    loop {
        let tick_start = Instant::now();
        report.inter_drain_max = report
            .inter_drain_max
            .max(tick_start.duration_since(last_tick));
        last_tick = tick_start;
        let force_full = report.ticks.is_multiple_of(20);
        engine
            .drain_discovery_shallow_from(session, force_full)
            .unwrap_or_else(|error| panic!("{what}: shallow drain failed: {error:#}"));
        engine
            .service_backlog_quantum(session)
            .unwrap_or_else(|error| panic!("{what}: service quantum failed: {error:#}"));
        report.ticks += 1;
        longest_tick = longest_tick.max(tick_start.elapsed());
        let now = SettleProgress::of(engine, owned);
        if now != progress {
            progress = now;
            moved_at = Instant::now();
        }
        report.pending_high_water = report
            .pending_high_water
            .max(engine.intake.pending_discovery_records.len());
        report.requested_high_water = report.requested_high_water.max(engine.refresh_queue.len());
        let owned_pending_request = engine.refresh_queue.keys().any(|pid| owned.contains(pid));
        let owned_pending_record = engine
            .intake.pending_discovery_records
            .iter()
            .any(|queued| owned.contains(&record_pid(&queued.record)));
        // An arm that the frame's limit cut off waits for a later pass.
        let owned_pending_arm = engine
            .view_table.views
            .iter()
            .any(|view| owned.contains(&view.pid()) && engine.resume_arm.is_queued(view.id()));
        if !owned_pending_request
            && !owned_pending_record
            && !owned_pending_arm
            && engine.pressure.pressure_episode.is_none()
            && !engine.pressure.pressure_rotation_pending
        {
            report.wall = start.elapsed();
            println!(
                "t8: {what}: settled in {} ticks ({:?}), pending high-water {}, requested high-water {}; engine time: {}",
                report.ticks,
                report.wall,
                report.pending_high_water,
                report.requested_high_water,
                engine.stage_timings.ops_line(),
            );
            return report;
        }
        let failure = if moved_at.elapsed() >= limits.stall {
            Some(format!("nothing moved for {:?}", limits.stall))
        } else if start.elapsed() >= limits.hard_end {
            Some(format!("hard end {:?}", limits.hard_end))
        } else {
            None
        };
        if failure.is_some() || curve_at.elapsed() >= Duration::from_secs(5) {
            curve_at = Instant::now();
            curve.push(format!(
                "t={}s ticks={} {progress:?} scans={} deferrals={} longest-tick={}ms",
                start.elapsed().as_secs(),
                report.ticks,
                engine.turnover.deep_scans,
                engine.discovery_deferrals(),
                std::mem::take(&mut longest_tick).as_millis(),
            ));
        }
        if let Some(failure) = failure {
            let episode_loss: Vec<_> = engine
                .publish.counters
                .object_skips
                .iter()
                .filter(|skip| {
                    skip.subject == "live discovery refresh"
                        || skip.subject == "live loader arming"
                        || skip.subject == "pressure service"
                        || skip.subject == "live discovery tick"
                })
                .collect();
            let sample_requests: Vec<u32> = engine
                .refresh_queue
                .keys()
                .filter(|pid| owned.contains(pid))
                .copied()
                .take(5)
                .collect();
            let pending_owned_records = engine
                .intake.pending_discovery_records
                .iter()
                .filter(|queued| owned.contains(&record_pid(&queued.record)))
                .count();
            // Minimal stuck-state census: owned views alive now, and how
            // many hold a loader context. Known limit (lane-A runtime):
            // the 256-view capacity is shared with ambient in System
            // scope, so reconcile evicts unadmitted owned views faster
            // than pressure admits them; viewless requests strand and the
            // rotation stalls. See the T8 report before rerunning.
            let owned_views = engine
                .view_table.views
                .iter()
                .filter(|view| owned.contains(&view.pid()))
                .count();
            let owned_armed = engine
                .view_table.views
                .iter()
                .filter(|view| owned.contains(&view.pid()))
                .filter(|view| !engine.loader_registry.ids_for_view(view.id()).is_empty())
                .count();
            panic!(
                "{what}: unsettled after {:?} ({failure}): owned-requests={} pending-owned-records={} requested-hw={} views={} owned-views={} owned-armed={} rotation={} truncated={} dropped={} passes={} attempts={} arms={} minted={} scans={} ticks={} engine-time=[{}] sample={sample_requests:?} episode_loss={episode_loss:?} curve={curve:#?}",
                start.elapsed(),
                engine
                    .refresh_queue
                    .keys()
                    .filter(|pid| owned.contains(pid))
                    .count(),
                pending_owned_records,
                report.requested_high_water,
                engine.view_table.views.len(),
                owned_views,
                owned_armed,
                engine.pressure.pressure_rotation_pending,
                engine.intake.discovery_truncated,
                engine.newcomer.newcomer_ages.dropped_unknown,
                engine.pressure.pressure_service_passes,
                engine.pressure.pressure_attempts,
                engine.loader.loader_arms,
                minted_ids(engine).len(),
                engine.turnover.deep_scans,
                report.ticks,
                engine.stage_timings.ops_line(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// FIRST live control: prove ticket spend fits and refuse on ambient
/// arming. A quiet window with no owned population must arm nothing;
/// then a small owned probe (3 provider children + the head) must spend
/// exactly 3 tickets on owned pids only, with zero loss. Any ambient
/// arming refuses the cell: G16 does not gate T8 only while the episode
/// is free of uncontrolled spend (the ticket-257 NO-NEED boundary).
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live_ticket_spend_control_refuses_ambient() {
    const WHAT: &str = "t8-live-control";
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    // Fixtures compile before capture: no forks inside the window.
    let fixtures = FixtureBuild::compile_all("live-control");
    let hints = vec![fixtures.early.clone(), fixtures.late.clone()];
    let (mut engine, mut session) = start_live_system_capture(hints, WHAT);

    // Quiet window: no owned population. Ambient EXECs may queue and
    // complete, but nothing may arm (no hinted provider is mapped).
    std::thread::sleep(Duration::from_secs(2));
    engine.drain_discovery(&mut session).expect("quiet drain");
    assert_eq!(
        engine.loader.loader_arms, 0,
        "{WHAT}: REFUSED: ambient arming during the quiet window ({} arms); the host is not controlled",
        engine.loader.loader_arms
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: REFUSED: ambient minted tickets in the quiet window"
    );

    // Owned probe: 3 provider children plus the head, behind one gate.
    let mut probe = Population::spawn_on(fixtures, 3, 3, false, true, None);
    let owned = probe.pids();
    let head_pid = probe.head_pid;
    assert_eq!(owned.len(), 4);
    probe.release_and_wait_ledgers();

    let settle = settle_live_episode(&mut engine, &mut session, &owned, WHAT);
    for child in &probe.children {
        if child.role == "head" {
            continue;
        }
        let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
        assert_eq!(
            ledgers.len(),
            1,
            "{WHAT}: single-burst probe emits one LEDGER"
        );
        assert_eq!(ledgers[0].burst, 1);
        assert!(ledgers[0].complete, "{WHAT}: probe ledger complete");
    }
    assert_eq!(
        engine.loader.loader_arms, 3,
        "{WHAT}: exactly the 3 owned probe arms"
    );
    assert_arms_are_whole(&engine, WHAT);
    assert_eq!(
        minted_ids(&engine),
        [1, 2, 3].into_iter().collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=3"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    // The head completed with no ticket: it has no loader context.
    if let Some(head_view) = engine.view_table.views.iter().find(|view| view.pid() == head_pid) {
        assert!(
            engine
                .loader_registry
                .ids_for_view(head_view.id())
                .is_empty(),
            "{WHAT}: the probe head must hold no loader context"
        );
    }
    assert_no_episode_loss(&engine, WHAT);

    probe.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    let fds_end = fd_count();
    println!(
        "t8: live-control: PASS: quiet 0 arms, probe 3 owned tickets, head 0, zero loss; ticks={} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle.ticks,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}

/// A privately owned cgroup v2 scope for the 257 wave (the i3a owned-cgroup
/// shape): one pid-suffixed directory under /sys/fs/cgroup holding exactly
/// the owned loads, removed once they are reaped. Creation heals a stale
/// EMPTY directory (a crashed run's litter) and refuses loudly on a live
/// one; `Drop` best-effort removes for panic paths.
struct OwnedCgroup {
    path: PathBuf,
}

impl OwnedCgroup {
    fn create(tag: &str, what: &str) -> Self {
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/p11scope-{tag}-{}",
            std::process::id()
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_dir(&path).unwrap_or_else(|error| {
                    panic!(
                        "{what}: stale cgroup {} is live, refusing: {error}",
                        path.display()
                    )
                });
                std::fs::create_dir(&path).unwrap_or_else(|error| {
                    panic!("{what}: creating cgroup {} failed: {error}", path.display())
                });
            }
            Err(error) => panic!("{what}: creating cgroup {} failed: {error}", path.display()),
        }
        assert!(
            path.join("cgroup.procs").is_file(),
            "{what}: {} is not a live cgroup (no cgroup.procs)",
            path.display()
        );
        Self { path }
    }

    fn move_in(&self, pid: u32, what: &str) {
        std::fs::write(self.path.join("cgroup.procs"), pid.to_string()).unwrap_or_else(|error| {
            panic!(
                "{what}: moving {pid} into {} failed: {error}",
                self.path.display()
            )
        });
    }

    fn members(&self, what: &str) -> BTreeSet<u32> {
        let text =
            std::fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_else(|error| {
                panic!("{what}: reading {} failed: {error}", self.path.display())
            });
        text.lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .collect()
    }

    fn remove(&self, what: &str) {
        std::fs::remove_dir(&self.path).unwrap_or_else(|error| {
            panic!(
                "{what}: removing cgroup {} failed: {error}",
                self.path.display()
            )
        });
    }
}

impl Drop for OwnedCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// Returns one pid to the parent cgroup when dropped unless disarmed.
/// Armed immediately after the test moves itself into the owned cgroup:
/// a panic before the explicit move-out then still vacates the cgroup,
/// so `OwnedCgroup::Drop` can remove the directory instead of littering
/// a root-owned one. Best-effort and panic-free by construction (`Drop`
/// ignores the write result); a `kill -9` of the harness still litters,
/// by design of signals, and refuses loudly on the next run.
struct CgroupMoveOutGuard {
    pid: u32,
    dest: PathBuf,
    armed: bool,
}

impl CgroupMoveOutGuard {
    fn arm(pid: u32, dest: PathBuf) -> Self {
        Self {
            pid,
            dest,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CgroupMoveOutGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::write(&self.dest, self.pid.to_string());
        }
    }
}

/// A panic between the cgroup move-in and move-out must not strand the
/// test thread in the owned cgroup (whose `remove_dir` would then fail,
/// littering a root-owned dir). The guard moves the pid back to the
/// parent cgroup when dropped unless disarmed; dropping never panics.
/// The file twin pins that disarming suppresses the write.
#[test]
fn cgroup_move_out_guard_returns_pid_to_parent_on_drop() {
    let dest = std::env::temp_dir().join(format!(
        "p11scope-guard-{}-cgroup.procs",
        std::process::id()
    ));
    std::fs::write(&dest, b"").unwrap();
    let pid = std::process::id();
    drop(CgroupMoveOutGuard::arm(pid, dest.clone()));
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), pid.to_string());
    std::fs::write(&dest, b"").unwrap();
    let mut guard = CgroupMoveOutGuard::arm(pid, dest.clone());
    guard.disarm();
    drop(guard);
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "");
    std::fs::remove_file(&dest).unwrap();
}

/// Panic-path twin of the move-out guard: a real panic unwinding through an
/// armed guard still runs the move-out write (the file carries the pid
/// afterwards), while a disarmed guard stays silent under the same panic.
/// The unwind must be caught — the guard's drop never panics itself.
#[test]
fn cgroup_move_out_guard_moves_pid_out_while_unwinding() {
    let dest = std::env::temp_dir().join(format!(
        "p11scope-guard-panic-{}-cgroup.procs",
        std::process::id()
    ));
    std::fs::write(&dest, b"").unwrap();
    let pid = std::process::id();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = CgroupMoveOutGuard::arm(pid, dest.clone());
        panic!("boom");
    }));
    assert!(
        caught.is_err(),
        "the panic must unwind through the armed guard"
    );
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        pid.to_string(),
        "unwinding through the guard runs the move-out write"
    );
    std::fs::write(&dest, b"").unwrap();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut guard = CgroupMoveOutGuard::arm(pid, dest.clone());
        guard.disarm();
        panic!("boom");
    }));
    assert!(
        caught.is_err(),
        "the panic must unwind through the disarmed guard"
    );
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        "",
        "a disarmed guard writes nothing while unwinding"
    );
    std::fs::remove_file(&dest).unwrap();
}

/// OD34 release-path cell 3.6 (loader half), corrected routing: 257 genuine
/// provider loads on a real kernel. Views gate loader arms, and the view
/// table holds 256, so the overflow strands at the VIEW gate: the 257th
/// process never gets a view, never attempts a loader arm, and the
/// loader-context refusal cannot fire here. The engine must name the
/// view-capacity gap (finite: emitted on the first at-capacity tick, and
/// published toward the report/JSON, where any skip forces PARTIAL) instead
/// of dropping the process silently; the stranded request stays queued for
/// a later slot ("queued is not loss"); and no loader arm ever refuses.
/// The 257th-ARM refusal itself is proven unprivileged through the real arm
/// path by `pressure_257th_loader_arm_through_real_path_is_a_named_gap`
/// (plus the owned twin `owned_prearm_at_256_contexts_names_the_capacity_gap`);
/// the ordinary view-exhaustion skip/retention shapes are pinned unprivileged
/// by `id_exhaustion_publishes_skip_instead_of_failing` and
/// `probationary_probe_keeps_provider_bearing_newcomer_queued_at_capacity`,
/// and the pressure twin by
/// `pressure_service_pass_without_evictable_view_rules_out_after_refusing_probe`
/// ("ruled out is not refused"). The healthy twin is the live control
/// `pressure_live_ticket_spend_control_refuses_ambient`: below capacity the
/// wave settles fully with zero loss and no capacity skip.
///
/// Cgroup-scoped by determinism, not by product need: under System scope
/// ambient processes share the 256 view slots, so whether the table sits
/// exactly full when the wave lands is host churn luck, and the skip's
/// timing flaps with it. The owned cgroup holds exactly the 257 loads — no
/// ambient anywhere — so the end state (256 housed, 1 stranded, skip
/// published) is forced on every host. The engine paths are
/// scope-independent: same admission gate, same skip text, same arm path.
/// Setup order is load-bearing: EXEC records are scope-gated at event time
/// (BPF `scope_auth`), so the test moves itself into the cgroup, spawns
/// the wave there (every EXEC in scope), then moves itself back out; no
/// tick runs until the wait loop, so enumeration never observes the test.
///
/// Bounded wait, never full settlement: the stranded request cannot settle
/// while the table is full, so the loop stops once every owned pid is
/// viewed or refresh-queued and the view-capacity skip is published. The
/// cell fails if the gap is missing (no skip), if a process is dropped
/// silently (owned neither viewed nor queued), or if a loader arm refuses.
/// One wave on a single provider file, released, then the bounded wait.
/// Expected ~2-4 min (bounded ~7 min on a loaded host), 257 sleeping
/// children (<512 MiB); any ambient arming refuses the cell as a scope leak.
#[test]
#[ignore = "privileged: live BPF cgroup-scoped 257-provider-load view-capacity gap; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_257_provider_loads_name_the_view_capacity_gap() {
    const WHAT: &str = "life-257-live";
    const LOADS: usize = 257;
    assert_privileged_lane(WHAT);
    // Explicit 256 below: this cell pins the view-capacity gap shape at a
    // fixed cap (257 loads over 256 views), not the production default
    // (pinned by default_deep_scan_cap_is_1024_by_guard_round).
    assert_eq!(
        MAX_LOADER_CONTEXTS, 256,
        "{WHAT}: views gate the 256 loader contexts one to one"
    );
    let wall_start = Instant::now();

    // Fixtures compile before capture: no forks inside the window.
    let fixtures = FixtureBuild::compile_all("life-257");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("life257", WHAT);
    let started = Instant::now();
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut cgroup_capture_args = cgroup_args(hints, cgroup.path.clone());
    cgroup_capture_args.max_scan_pids = Some(256);
    let mut engine =
        Engine::discover(&cgroup_capture_args, &scope, None).expect("live cgroup discovery");
    let mut session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: start_session failed: {error:#}"));
    println!("t8: {WHAT}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader.loader_arms, 0,
        "{WHAT}: capture startup arms nothing"
    );

    // Born inside the scope: the test moves itself in, spawns the wave
    // there, then moves itself back out. No tick runs on this path, so
    // enumeration only ever sees the wave.
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    // Armed before any fallible step: a panic below still vacates the
    // cgroup, so the directory removes instead of littering root-owned.
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    assert!(
        cgroup.members(WHAT).contains(&this),
        "{WHAT}: the test must spawn from inside the cgroup"
    );
    let mut population = Population::spawn_on(fixtures, LOADS, LIVE_REPEAT, false, false, None);
    assert_eq!(population.children.len(), LOADS);
    let owned = population.pids();
    assert_eq!(owned.len(), LOADS);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    assert_eq!(
        cgroup.members(WHAT),
        owned,
        "{WHAT}: the cgroup holds exactly the 257 owned loads"
    );
    population.release_and_wait_ledgers();
    for child in &population.children {
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1, "{WHAT}: {} bursts once", child.pid());
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }

    // Bounded wait for the stable stranded state: every owned pid viewed
    // or refresh-queued (nothing silently dropped), and the view-capacity
    // skip published. Full settlement is impossible by design — the
    // overflow request stays queued while the table is full — so this
    // loop never waits for it. Production cadence per tick, as in
    // `settle_live_episode`. The bound is a hang guard, not a bar: one
    // tick costs ~20 s when the host is loaded (reconcile sweeps over
    // 257 members plus the burst-event drain), 4-8 ticks house the wave,
    // and 300 s holds twice the worst observed ~170 s — the same shape
    // as the quota cell's 600 s wave bound for its slow spawns.
    const STRANDED_WAIT: Duration = Duration::from_secs(300);
    let start = Instant::now();
    let deadline = start + STRANDED_WAIT;
    let mut ticks = 0u64;
    let view_gap_reason = "capture process-view capacity 256 was exhausted".to_string();
    // A pid is accounted when viewed or queued; the union cannot
    // double-count a pid that is both.
    let accounted_owned = |engine: &Engine| -> BTreeSet<u32> {
        engine
            .view_table.views
            .iter()
            .map(|view| view.pid())
            .filter(|pid| owned.contains(pid))
            .chain(
                engine
                    .refresh_queue
                    .keys()
                    .filter(|pid| owned.contains(pid))
                    .copied(),
            )
            .collect()
    };
    loop {
        let force_full = ticks.is_multiple_of(20);
        engine
            .drain_discovery_shallow(&mut session, force_full)
            .unwrap_or_else(|error| panic!("{WHAT}: shallow drain failed: {error:#}"));
        engine
            .service_backlog_quantum(&mut session)
            .unwrap_or_else(|error| panic!("{WHAT}: service quantum failed: {error:#}"));
        ticks += 1;
        let viewed: usize = engine
            .view_table.views
            .iter()
            .filter(|view| owned.contains(&view.pid()))
            .count();
        let queued: usize = engine
            .refresh_queue
            .keys()
            .filter(|pid| owned.contains(pid))
            .count();
        let accounted = accounted_owned(&engine);
        let gap_in_counters =
            engine.publish.counters.object_skips.iter().any(|skip| {
                skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
            });
        if ticks.is_multiple_of(10) {
            println!(
                "life: {WHAT}: tick {ticks}: views={} owned-viewed={viewed} owned-queued={queued} accounted={} gap={gap_in_counters} arms={} expired_quantum={}",
                engine.view_table.views.len(),
                accounted.len(),
                engine.loader.loader_arms,
                engine
                    .publish.counters
                    .object_skips
                    .iter()
                    .any(|skip| skip.reason.contains("quantum exhausted")),
            );
        }
        if accounted.len() == LOADS && gap_in_counters {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{WHAT}: stranded state unreachable after {:?}: ticks={ticks} views={} owned-viewed={viewed} owned-queued={queued} accounted={} gap_in_counters={gap_in_counters} arms={} minted={} truncated={} skips={:?}",
            start.elapsed(),
            engine.view_table.views.len(),
            accounted.len(),
            engine.loader.loader_arms,
            minted_ids(&engine).len(),
            engine.capture_facts().discovery_truncated,
            engine
                .publish.counters
                .object_skips
                .iter()
                .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                .collect::<Vec<_>>(),
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // The real gap: the view gate names its capacity, in the counters and
    // published toward the report/JSON (any skip forces PARTIAL there).
    // Missing in either place is silence, and fails.
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
        }),
        "{WHAT}: the overflow names the view capacity in the counters: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
        }),
        "{WHAT}: the view-capacity gap reaches the published plan: {:?}",
        engine.publish.plan.skipped
    );
    // Engine->render seam pin: the skip the engine actually produced must
    // carry the full structural sentence and project to the normalized
    // named reason and text line. Drift in the engine sentence fails here.
    let full_view_reason =
        "capture process-view capacity 256 was exhausted; remaining generations were not scanned"
            .to_string();
    for (label, found) in [
        (
            "counters",
            engine
                .publish.counters
                .object_skips
                .iter()
                .find(|skip| {
                    skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
                })
                .expect("the overflow names the view capacity in the counters"),
        ),
        (
            "plan",
            engine
                .publish.plan
                .skipped
                .iter()
                .find(|skip| {
                    skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
                })
                .expect("the view-capacity gap reaches the published plan"),
        ),
    ] {
        assert_eq!(
            found.reason, full_view_reason,
            "{WHAT}: the produced {label} reason matches the render allowlist exactly"
        );
        let projected = crate::render::capture_skipped_out(found);
        assert_eq!(
            projected.name, "discovery subject",
            "{WHAT}: the produced {label} skip projects to the discovery name"
        );
        assert_eq!(
            projected.reason,
            "capture process-view capacity was exhausted; remaining generations were not scanned",
            "{WHAT}: the produced {label} skip projects to the named reason"
        );
    }
    let text = {
        let mut ev = crate::render::tests::evidence();
        ev.skipped = engine
            .publish.plan
            .skipped
            .iter()
            .map(crate::render::capture_skipped_out)
            .collect();
        ev.verdict();
        crate::render::scope_summary("pid", &[], &ev)
    };
    assert!(
        text.contains(
            "capture process-view capacity was exhausted; remaining generations were not scanned: 1"
        ),
        "{WHAT}: the text line names the limit: {text}"
    );
    // Nothing silently dropped: every owned pid is still viewed or queued.
    let accounted = accounted_owned(&engine);
    assert_eq!(
        accounted, owned,
        "{WHAT}: every owned load is viewed or queued, none silently dropped"
    );
    // Views gated first: no loader arm ever refused.
    assert_eq!(
        engine.loader_registry.discovery_truncated(),
        0,
        "{WHAT}: no loader arm refused"
    );
    assert_arms_are_whole(&engine, WHAT);
    let failed: Vec<_> = engine
        .arm_outcomes()
        .iter()
        .filter(|arm| {
            use crate::discovery::engine::ArmOutcomeKind::{Changed, Deferred, NotArmable};
            !matches!(arm.kind, Changed | Deferred { .. } | NotArmable)
        })
        .collect();
    assert!(
        failed.is_empty(),
        "{WHAT}: an arm may only be put off: {failed:?}"
    );
    // Non-vacuity: the wave really flowed through views into arms.
    assert!(
        engine.loader.loader_arms > 0,
        "{WHAT}: at least one owned view armed"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    println!(
        "life: 257-live: PASS: view capacity named, nothing dropped, no loader refusal; ticks={ticks} wall={:?} VmHWM={}KiB",
        wall_start.elapsed(),
        vm_hwm_kb(),
    );
}

/// OD34 release-path cell 3.6 (image half): 262,145 genuine process births
/// on a real kernel spend the 262,144 image tickets; births past the budget
/// are counted identity refusals, never silence. Each `/usr/bin/true`
/// spawn burns at least one ticket through the Detailed fork wrapper, so
/// the full wave must cross the budget on any controlled host; the cell
/// then proves the ceiling holds (no reset, no reuse) and the production
/// evidence names the refusals. Expected ~2-6 min, live 8 children, bounded
/// 10 min. The wave runs 8-wide so the widened budget still fits the
/// unchanged 600 s wave bound (ADR identity-design R1: sequential spawns
/// measured ~400/s would need ~11 min for 262,145 births). Deliberate
/// exception to the no-fork-during-capture rule: the owned, counted,
/// in-loop-reaped spawns are the stimulus, and nothing is drained while
/// they run.
#[test]
#[ignore = "privileged: live BPF 262145-image ticket-quota gap; run as root with --ignored --test-threads=1 under the privileged lane"]
fn image_quota_262145_births_are_counted_identity_refusals() {
    use p11scope_ebpf_common::{IMAGE_IDENTITY_TICKET_LIMIT, ImageIdentityControl};
    const WHAT: &str = "life-quota-live";
    const BIRTHS: usize = IMAGE_IDENTITY_TICKET_LIMIT as usize + 1;
    const WAVE_DEADLINE: Duration = Duration::from_secs(600);
    const WAVE_WIDTH: usize = 8;
    assert_privileged_lane(WHAT);
    assert_eq!(
        IMAGE_IDENTITY_TICKET_LIMIT, 262_144,
        "{WHAT}: the cell proves the real 262,144"
    );
    let wall_start = Instant::now();
    let true_bin = ["/usr/bin/true", "/bin/true"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{WHAT}: no true binary to spawn"));

    // One hint keeps discovery shaped like production; nothing maps it, so
    // nothing arms and no ticket is spent by the observer itself.
    let fixtures = FixtureBuild::compile_all("life-quota");
    let hints = vec![fixtures.early.clone()];
    let (engine, session) = start_live_system_capture(hints, WHAT);
    let read_control = |session: &crate::attach::Session| {
        let map: aya::maps::Array<_, ImageIdentityControl> = aya::maps::Array::try_from(
            session
                .ebpf
                .map_for_test("COOKIE_CTL")
                .unwrap_or_else(|| panic!("{WHAT}: COOKIE_CTL map missing")),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: COOKIE_CTL map: {error}"));
        map.get(&0, 0)
            .unwrap_or_else(|error| panic!("{WHAT}: COOKIE_CTL cell: {error}"))
    };
    let start_control = read_control(&session);
    assert_eq!(
        start_control.limit, 262_144,
        "{WHAT}: the loader publishes the real limit"
    );
    assert!(
        start_control.next_ticket < 262_144,
        "{WHAT}: REFUSED: ambient already spent the budget (next_ticket={}); the host is not controlled",
        start_control.next_ticket
    );

    // Bounded-parallel wave: at most WAVE_WIDTH owned children alive, every
    // child reaped in the loop, exits still asserted one by one.
    let mut in_flight: VecDeque<Child> = VecDeque::with_capacity(WAVE_WIDTH);
    let mut spawned = 0usize;
    let mut reaped = 0usize;
    while reaped < BIRTHS {
        while spawned < BIRTHS && in_flight.len() < WAVE_WIDTH {
            spawned += 1;
            in_flight.push_back(
                Command::new(&true_bin)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .env_clear()
                    .spawn()
                    .unwrap_or_else(|error| panic!("{WHAT}: spawn {spawned}: {error}")),
            );
        }
        let mut child = in_flight.pop_front().expect("in-flight birth");
        let status = child
            .wait()
            .unwrap_or_else(|error| panic!("{WHAT}: reap {}: {error}", reaped + 1));
        reaped += 1;
        assert!(status.success(), "{WHAT}: owned birth {reaped} exits 0");
        if reaped.is_multiple_of(4096) {
            assert!(
                wall_start.elapsed() < WAVE_DEADLINE,
                "{WHAT}: birth wave exceeded its bound at {reaped}/{BIRTHS}"
            );
            println!(
                "life: {WHAT}: {reaped}/{BIRTHS} births after {:?}",
                wall_start.elapsed()
            );
        }
    }
    let quota = read_control(&session);
    assert_eq!(
        quota.next_ticket, 262_144,
        "{WHAT}: 262,145 owned births spend the whole budget"
    );
    assert!(
        quota.unavailable >= 1,
        "{WHAT}: births past the budget are counted refusals: {quota:?}"
    );
    let kernel = crate::metrics::kernel_evidence(&session)
        .unwrap_or_else(|error| panic!("{WHAT}: kernel evidence: {error:#}"));
    assert!(
        kernel.control.identity_unavailable >= 1,
        "{WHAT}: the refusal count reaches production evidence"
    );
    assert!(
        kernel.control.identity_budget_exhausted,
        "{WHAT}: production evidence names the spent budget"
    );

    // The ceiling holds: 100 more births spend nothing and stay counted.
    for birth in 1..=100 {
        let status = Command::new(&true_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .spawn()
            .unwrap_or_else(|error| panic!("{WHAT}: extra spawn {birth}: {error}"))
            .wait()
            .unwrap_or_else(|error| panic!("{WHAT}: extra reap {birth}: {error}"));
        assert!(status.success(), "{WHAT}: extra birth {birth} exits 0");
    }
    let held = read_control(&session);
    assert_eq!(
        held.next_ticket, 262_144,
        "{WHAT}: the ticket counter never resets or reuses"
    );
    assert!(
        held.unavailable >= quota.unavailable,
        "{WHAT}: refusals keep counting: {} -> {}",
        quota.unavailable,
        held.unavailable
    );

    drop(session);
    drop(engine);
    drop(fixtures);
    println!(
        "life: quota-live: PASS: 262,145 births, next_ticket=262144, unavailable={} (start {}); wall={:?} VmHWM={}KiB",
        held.unavailable,
        start_control.next_ticket,
        wall_start.elapsed(),
        vm_hwm_kb(),
    );
}
