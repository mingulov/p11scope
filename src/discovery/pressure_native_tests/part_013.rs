
/// Label of the all-blocked twin.
const TWIN: &str = "t8-twin";

/// The separately declared all-blocked/N+1 twin: a TRUE live
/// all-blocked episode in two phases, mirroring the deterministic unit
/// twin `pressure_all_blocked_fifo_refuses_once_then_advances` on genuine
/// records. Phase 1 arms 256 retained obligations via burst 1 plus a full
/// settle (exactly 256 arms, tickets 1..=256, zero loss; the map fills
/// to exactly 256 owned keys with no 257th owned arrival). Phase 2 refills
/// the request map through the same `request_refresh_consumed` seam the
/// unit twin uses — the obligations are genuinely live (real pids, real
/// views, real loader contexts from a real settled capture) — then parks
/// a genuine fresh-EXEC head against the full blocked map. Every queued
/// request is ineligible (its owner holds a live loader context), so the
/// head is deferred exactly once with no loss (zero truncation, zero
/// dropped age, one unfinished row), zero safe scans and zero selection
/// attempts. No capacity reset at the deferral: all 256 contexts survive
/// identical, views stay live, no retirements queued. The suffix then
/// advances through ordinary service (FIFO progress): a bounded run of
/// forced full ticks scans the serviced prefix, so scan work grows and
/// the live floor drops below the checkpoint. Map convergence is
/// deliberately not pinned: at live-256 the post-retirement rescan
/// systematically defers behind the tick quantum (the initial scan phase
/// consumes it scan-until-expiry over the 256 refreshed views, and
/// retirement detaches add wall-time, so every refilled request is
/// retained while its contexts retire). Rearm is ordinary service, not
/// a stall: once the rotation nears completion, later ticks may rearm
/// retired owned views through recycled loader slots (slots recycle
/// under pressure with fresh incarnations, per
/// `loader_registry_reuses_freed_slots_and_retires_contexts` and
/// `loader_257th_arm_succeeds_after_one_retirement`; phase 1 spent the
/// fresh IDs, never the slots; hosted traces rearm after near-empty
/// ticks and idle after fully drained ones). Whether rearm lands
/// inside the fixed
/// window depends on the host-speed-dependent per-tick prefix, so each
/// suffix tick carries a typed verdict — retire, steady, or
/// ledger-proven rearm (no owned churn, generation-stable owned views,
/// no failed attempts, no foreign or occupied prepares, exact
/// conservation, head unarmed with accounted request state) —
/// instead of a monotonic minted shape. Only progress, the
/// sticky unfinished row and the head's eventual admission are pinned:
/// the deferral leaves PARTIAL evidence, never loss. Deferral defers
/// SERVICE, not identity tracking: views cap at 1024, so the deferred
/// head may legitimately hold a tracking view once service idles
/// post-rotation — and its first request may legitimately admit
/// pre-kill once the refresh map drains below capacity (Shape C
/// ruling: the pass cursor retries the member into freed space).
/// Arming, tickets and loader slots stay untouched, and a head
/// without a queued request is P3-ineligible since the probe gates
/// on one. The admission latch replays every head queue event in
/// ledger order across suffix, gap drain and kill leg alike, so no
/// service window goes unobserved; a kill-one leg still sacrifices
/// an owned child after the ledgers to force the admission the fast
/// path may already have produced. Own episode, own capture, fresh
/// ticket budget.
///
/// Cgroup-scoped by determinism, not by product need (the 257 cell's
/// pattern): under System scope ambient EXECs share the burst batches,
/// so batch purity is host-churn luck. The engine paths are
/// scope-independent, so the twin pins the identical episode with the
/// ambient lottery removed; the REFUSED gates below stay as scope-leak
/// detectors.
///
/// The pre-twin shape (257 genuine EXECs in one batch, head last) is NOT
/// all-blocked: it converges to admitted-head under any working fix, so
/// its refusal asserts encoded the lane-A stall. That shape is preserved
/// as the `pressure_live256_unparked_head_control_admits` control, which
/// proves the deferral pins the all-blocked precondition: without the full
/// blocked map the same head is admitted with zero loss.
#[test]
#[ignore = "privileged: live BPF all-blocked negative twin; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live256_all_blocked_twin_refuses_once() {
    const WHAT: &str = TWIN;
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let mut twin = BlockedTwin::start();
    let armed = twin.arm_every_provider();
    twin.drain_the_lag();
    let before_dispatch = twin.park_the_head();
    twin.assert_the_head_deferred(&armed.contexts_before, &before_dispatch);
    let before_suffix = twin.pin_the_full_map();
    let mut latch = HeadLatch::Unadmitted;
    let serviced = twin.serve_the_full_map(&before_suffix, &mut latch);
    twin.assert_the_deferral_is_sticky(&before_suffix, serviced);
    twin.assert_capacity_is_kept(&before_suffix, &latch);
    twin.drain_after_the_second_burst(&mut latch);
    let before_kill = twin.end_one_provider();
    twin.wait_for_the_head(&before_kill, &mut latch);
    twin.assert_the_head_only_waited(&before_kill, before_suffix.arming_skips);

    let serial_delta = twin
        .engine
        .refresh_queue
        .last_serial_for_test()
        .saturating_sub(armed.serial_before);
    let passes_end = twin.engine.pressure.pressure_service_passes;
    let attempts_end = twin.engine.pressure.pressure_attempts;
    let arms_end = twin.engine.loader.loader_arms;
    let BlockedTwin {
        engine,
        session,
        cgroup,
        mut population,
        ..
    } = twin;
    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: twin: PASS: 1 deferral, sticky unfinished row, FIFO progress ({serviced} contexts replaced), 256 contexts survive deferral, head request admitted; serial_delta={serial_delta} arm_ticks={} suffix_ticks=8 passes={passes_end} attempts={attempts_end} arms={arms_end} inter_drain_max={:?} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        armed.settle1.ticks,
        armed.settle1.inter_drain_max,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}

/// The live all-blocked twin: one capture, its 256 armed providers, and the
/// fresh head that parks behind them.
struct BlockedTwin {
    engine: Engine,
    session: crate::attach::Session,
    cgroup: OwnedCgroup,
    population: Population,
    /// The 256 armed providers.
    owned: BTreeSet<u32>,
    /// The providers and the head.
    owned2: BTreeSet<u32>,
    head_pid: u32,
}

/// What the armed checkpoint left behind.
struct ArmedCheckpoint {
    serial_before: u64,
    settle1: SettleReport,
    contexts_before: BTreeMap<u32, Vec<u16>>,
}

/// Service counts just before the head batch is dispatched.
struct BeforeDispatch {
    passes: u64,
    attempts: u64,
    scans: u64,
}

/// State at the start of ordinary service over the full map.
struct BeforeSuffix {
    views: SuffixTickStart,
    probation: u64,
    scans: u64,
    arming_skips: usize,
}

/// Loss counts just before one provider ends.
struct BeforeKill {
    truncated: u64,
    exit_ended: u64,
}

impl BlockedTwin {
    /// Starts the capture and spawns the 256 providers inside its scope.
    fn start() -> Self {
        const WHAT: &str = TWIN;
        let fixtures = FixtureBuild::compile_all("twin");
        let hints = vec![fixtures.early.clone()];
        let cgroup = OwnedCgroup::create("twin", WHAT);
        let started = Instant::now();
        let scope = crate::scope::capture_cgroup(&cgroup.path)
            .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
        let mut engine = Engine::discover(&cgroup_args(hints, cgroup.path.clone()), &scope, None)
            .expect("live cgroup discovery");
        let session = engine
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

        // Phase 1: 256 retained provider children, no head yet. Release 1
        // warms every provider table (cold tables publish nothing) and ledgers
        // the old independent calls.
        //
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
        let mut population =
            Population::spawn_on(fixtures, 256, LIVE_REPEAT, false, false, Some(LIVE_REPEAT2));
        assert_eq!(population.children.len(), 256);
        assert_eq!(
            engine.loader.loader_arms, 0,
            "{WHAT}: no arming before the first drain"
        );
        std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
            .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
        move_out.disarm();
        population.release_and_wait_ledgers();
        let owned: BTreeSet<u32> = population.pids();
        assert_eq!(owned.len(), 256);
        assert_eq!(
            cgroup.members(WHAT),
            owned,
            "{WHAT}: the cgroup holds exactly the 256 owned providers"
        );
        Self {
            engine,
            session,
            cgroup,
            population,
            owned2: owned.clone(),
            owned,
            head_pid: 0,
        }
    }

    /// Collects and applies burst 1, and settles until all 256 are armed.
    fn arm_every_provider(&mut self) -> ArmedCheckpoint {
        const WHAT: &str = TWIN;
        let Self { engine, session, owned, .. } = self;
        // Burst 1 must be pure-owned: any ambient EXEC would park against the
        // filling map and spend work the armed checkpoint forbids. The cgroup
        // scope gates ambient EXECs at event time, so the gate below is a
        // scope-leak detector, not a noise lottery.
        let serial_before = engine.refresh_queue.last_serial_for_test();
        let (records, malformed, _) = engine
            .collect_frame_discovery(session)
            .unwrap_or_else(|error| panic!("{WHAT}: burst 1 collect failed: {error:#}"));
        assert_eq!(malformed, 0, "{WHAT}: the burst 1 batch must be clean");
        let owned_execs: BTreeMap<u32, u64> = records
            .iter()
            .filter(|record| record.kind == DISCOVERY_KIND_EXEC && owned.contains(&record_pid(record)))
            .map(|record| (record_pid(record), record.hook_ts_ns))
            .collect();
        assert_eq!(
            owned_execs.len(),
            owned.len(),
            "{WHAT}: every owned pid produced a genuine EXEC"
        );
        let ambient_execs = ambient_exec_pids(&records, owned);
        assert!(
            ambient_execs.is_empty(),
            "{WHAT}: REFUSED: ambient EXECs in the burst 1 batch ({ambient_execs:?}); refuses the cell as a scope leak"
        );
        println!(
            "t8: {WHAT}: burst 1 collected: {} records, 256 owned EXECs",
            records.len()
        );

        engine
            .apply_discovery_batch(session, records, malformed)
            .unwrap_or_else(|error| panic!("{WHAT}: burst 1 apply failed: {error:#}"));
        let settle1 = settle_live_episode(engine, session, owned, WHAT);

        // The armed checkpoint: 256 live obligations, exactly 256 arms, zero
        // loss. Passes and attempts are observations only here: the cgroup
        // scope admits no ambient EXEC to park, so they reflect owned-only
        // service (the positive tolerates the same); only the deferral's own
        // deltas pin zero transactions/attempts.
        assert_eq!(engine.loader.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
        assert_arms_are_whole(engine, WHAT);
        assert_eq!(
            minted_ids(engine),
            (1..=256).collect::<BTreeSet<_>>(),
            "{WHAT}: tickets 1..=256"
        );
        assert_no_ambient_arms(engine, owned, WHAT);
        assert_no_episode_loss(engine, WHAT);
        println!(
            "t8: {WHAT}: armed checkpoint: passes={} attempts={} arms={} scans={}",
            engine.pressure.pressure_service_passes,
            engine.pressure.pressure_attempts,
            engine.loader.loader_arms,
            engine.turnover.deep_scans
        );
        assert!(
            engine.view_table.exec_rearm_views.is_empty(),
            "{WHAT}: no rearm markers before the deferral"
        );
        assert!(
            engine.retire.retirement_intents.is_empty(),
            "{WHAT}: arming queues no retirements"
        );
        let armed_views = engine
            .view_table.views
            .iter()
            .filter(|view| owned.contains(&view.pid()))
            .count();
        assert_eq!(armed_views, 256, "{WHAT}: 256 live armed views");
        for view in &engine.view_table.views {
            if owned.contains(&view.pid()) {
                assert!(
                    view.still_the_same(),
                    "{WHAT}: armed pid {} stays live",
                    view.pid()
                );
            }
        }
        let contexts_before: BTreeMap<u32, Vec<u16>> = engine
            .view_table.views
            .iter()
            .filter(|view| owned.contains(&view.pid()))
            .map(|view| {
                (
                    view.pid(),
                    engine
                        .loader_registry
                        .ids_for_view(view.id())
                        .iter()
                        .map(|id| id.get())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(contexts_before.len(), 256, "{WHAT}: 256 armed obligations");
        assert!(
            contexts_before.values().all(|ids| ids.len() == 1),
            "{WHAT}: one live obligation per armed pid"
        );
        twin_census(engine, owned, "armed", WHAT);
        ArmedCheckpoint {
            serial_before,
            settle1,
            contexts_before,
        }
    }

    /// Serves the requests the settle left over.
    fn drain_the_lag(&mut self) {
        const WHAT: &str = TWIN;
        let Self { engine, session, owned, .. } = self;
        // One extra drain+service tick for lagging requests: the refill needs
        // an empty map, and a request dispatched in the settle's last drain
        // may still need one service. The cgroup scope admits no ambient, so
        // anything more than one tick of lag — residue or fresh loss — refuses
        // the cell as a scope leak. No extended drain loop: under System scope
        // extra drains only extend storm exposure, and the single tick keeps
        // the twin and the control identical here.
        engine
            .drain_discovery_shallow(session, false)
            .unwrap_or_else(|error| panic!("{WHAT}: lag drain failed: {error:#}"));
        engine
            .service_backlog_quantum(session)
            .unwrap_or_else(|error| panic!("{WHAT}: lag service failed: {error:#}"));
        assert_eq!(
            engine.intake.discovery_truncated, 0,
            "{WHAT}: REFUSED: fresh loss in the seam window (truncated={}); refuses the cell as a scope leak",
            engine.intake.discovery_truncated
        );
        assert!(
            engine.refresh_queue.is_empty(),
            "{WHAT}: REFUSED: residue in the map ({} keys: {:?}); refuses the cell as a scope leak",
            engine.refresh_queue.len(),
            engine.refresh_queue.keys().take(8).collect::<Vec<_>>()
        );
        twin_census(engine, owned, "lagged", WHAT);
    }

    /// Refills the request map, spawns the head and dispatches its batch.
    fn park_the_head(&mut self) -> BeforeDispatch {
        const WHAT: &str = TWIN;
        let Self { engine, session, cgroup, population, owned, owned2, head_pid, .. } = self;
        // Phase 2: refill the request map through the same consumed-request
        // seam the unit twin uses. The obligations are genuinely live: real
        // pids, real views, real loader contexts from the settled capture.
        for pid in owned.iter() {
            assert!(
                engine.request_refresh_consumed(*pid, crate::attach::monotonic_ns()),
                "{WHAT}: request for armed pid {pid} consumes"
            );
        }
        assert_eq!(
            engine.refresh_queue.len(),
            256,
            "{WHAT}: the map is full of live obligations"
        );

        // The fresh head parks against the full blocked map. Its batch must
        // hold no other request-creating arrival: at a full blocked map any
        // unknown-pid consumed record would corrupt the exactly-once deferral.
        // Born inside the scope, like the wave: move in, spawn, move out.
        let this = std::process::id();
        cgroup.move_in(this, WHAT);
        let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
        let head = population.spawn_head(WHAT);
        *head_pid = head;
        let head_pid = head;
        std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
            .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
        move_out.disarm();
        *owned2 = population.pids();
        assert_eq!(owned2.len(), 257);
        assert_eq!(
            cgroup.members(WHAT),
            *owned2,
            "{WHAT}: the cgroup holds exactly the 257 owned pids"
        );
        let (head_records, head_malformed, _) = engine
            .collect_frame_discovery(session)
            .unwrap_or_else(|error| panic!("{WHAT}: head collect failed: {error:#}"));
        assert_eq!(head_malformed, 0, "{WHAT}: the head batch must be clean");
        let head_execs: Vec<u64> = head_records
            .iter()
            .filter(|record| record.kind == DISCOVERY_KIND_EXEC && record_pid(record) == head_pid)
            .map(|record| record.hook_ts_ns)
            .collect();
        assert_eq!(
            head_execs.len(),
            1,
            "{WHAT}: the head produced exactly one genuine EXEC"
        );
        let head_ambient = ambient_exec_pids(&head_records, owned2);
        assert!(
            head_ambient.is_empty(),
            "{WHAT}: REFUSED: ambient EXECs in the head batch ({head_ambient:?}); refuses the cell as a scope leak"
        );
        let foreign: BTreeSet<u32> = head_records
            .iter()
            .map(record_pid)
            .filter(|pid| !owned2.contains(pid))
            .collect();
        assert!(
            foreign.is_empty(),
            "{WHAT}: REFUSED: foreign records in the head batch ({foreign:?}); refuses the cell as a scope leak"
        );
        println!(
            "t8: {WHAT}: head batch collected: {} records, head EXEC present",
            head_records.len()
        );

        // Dispatch the head batch DIRECTLY through the production dispatch,
        // exactly as the unit twin does: the apply wrapper's trailing
        // inventory tick would begin FIFO service (retire churn) before the
        // deferral is observed. No nested ring pull can run here: with
        // every candidate blocked, no service pass runs to invoke the
        // collector, so the batch in hand is the whole input.
        let before = BeforeDispatch {
            passes: engine.pressure.pressure_service_passes,
            attempts: engine.pressure.pressure_attempts,
            scans: engine.turnover.deep_scans,
        };
        let mut queued: Vec<QueuedDiscoveryRecord> = head_records
            .into_iter()
            .map(|record| QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            })
            .collect();
        let mut collect = Engine::collect_discovery_records;
        engine
            .process_discovery_records(
                session,
                &mut queued,
                &mut PendingViewRetirements::new(),
                &mut true,
                &mut collect,
                &mut PauseClosure::new(true),
            )
            .unwrap_or_else(|error| panic!("{WHAT}: head dispatch failed: {error:#}"));
        assert!(queued.is_empty(), "{WHAT}: the head batch fully dispatches");
        twin_census(engine, owned2, "dispatched", WHAT);
        before
    }
}
