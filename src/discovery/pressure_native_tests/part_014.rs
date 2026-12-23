
/// The unparked-head control for the all-blocked twin: the identical
/// phase-1 arming (256 obligations, 256 arms, zero loss, never parked),
/// but the fresh head arrives against an EMPTY map (no refilled
/// requests), so it never parks, is never refused, and is admitted with
/// zero loss while consuming no loader ticket (provider-free views stay
/// unarmed). This control proves the twin's deferral pins the all-blocked
/// precondition: break the full blocked map and the same head is
/// admitted, not refused. Release 2, the post drain and the LEDGER checks
/// match the twin (the control's small map additionally settles, which
/// the twin's full map structurally cannot), so the request-map refill
/// is the only variable.
///
/// Cgroup-scoped by determinism like the twin (the 257 cell's pattern):
/// the engine paths are scope-independent, so the control pins the
/// identical admission with the ambient lottery removed; the REFUSED
/// gates below stay as scope-leak detectors.
#[test]
#[ignore = "privileged: live BPF unparked-head control; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live256_unparked_head_control_admits() {
    const WHAT: &str = "t8-unparked";
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let fixtures = FixtureBuild::compile_all("unparked");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("unparked", WHAT);
    let started = Instant::now();
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut engine = Engine::discover(&cgroup_args(hints, cgroup.path.clone()), &scope, None)
        .expect("live cgroup discovery");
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

    // Phase 1, identical to the twin: 256 retained provider children, no
    // head yet; release 1 warms every provider table and ledgers burst 1.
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

    let serial_before = engine.refresh_queue.last_serial_for_test();
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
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
    let ambient_execs = ambient_exec_pids(&records, &owned);
    assert!(
        ambient_execs.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the burst 1 batch ({ambient_execs:?}); refuses the cell as a scope leak"
    );
    println!(
        "t8: {WHAT}: burst 1 collected: {} records, 256 owned EXECs",
        records.len()
    );

    engine
        .apply_discovery_batch(&mut session, records, malformed)
        .unwrap_or_else(|error| panic!("{WHAT}: burst 1 apply failed: {error:#}"));
    let settle1 = settle_live_episode(&mut engine, &mut session, &owned, WHAT);

    // The same armed checkpoint as the twin. Passes and attempts are
    // observations only: the cgroup scope admits no ambient to park, so
    // they reflect owned-only service.
    assert_eq!(engine.loader.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
    assert_arms_are_whole(&engine, WHAT);
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    assert_no_episode_loss(&engine, WHAT);
    println!(
        "t8: {WHAT}: armed checkpoint: passes={} attempts={} arms={} scans={}",
        engine.pressure.pressure_service_passes,
        engine.pressure.pressure_attempts,
        engine.loader.loader_arms,
        engine.turnover.deep_scans
    );

    // The broken precondition: no request-map refill, so the map stays
    // empty and the head cannot park. One lag tick first, exactly as the
    // twin does, so the refill step stays the only variable.
    engine
        .drain_discovery_shallow(&mut session, false)
        .unwrap_or_else(|error| panic!("{WHAT}: lag drain failed: {error:#}"));
    engine
        .service_backlog_quantum(&mut session)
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

    // The same fresh head against the empty map, under the same batch
    // purity gates as the twin. Born inside the scope, like the wave.
    cgroup.move_in(this, WHAT);
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    let head_pid = population.spawn_head(WHAT);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    let owned2 = population.pids();
    assert_eq!(owned2.len(), 257);
    assert_eq!(
        cgroup.members(WHAT),
        owned2,
        "{WHAT}: the cgroup holds exactly the 257 owned pids"
    );
    let (head_records, head_malformed, _) = engine
        .collect_frame_discovery(&mut session)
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
    let head_ambient = ambient_exec_pids(&head_records, &owned2);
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

    // Dispatch directly, exactly as the twin does, so the request-map
    // refill stays the only variable: an empty map consumes the head.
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
            &mut session,
            &mut queued,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: head dispatch failed: {error:#}"));
    assert!(queued.is_empty(), "{WHAT}: the head batch fully dispatches");

    // The control predicates: the unparked head consumes a request and is
    // never refused.
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "{WHAT}: the unparked head is not refused"
    );
    assert!(
        engine.refresh_queue.contains_key(&head_pid),
        "{WHAT}: the unparked head consumes a request"
    );
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: the unparked head drops nothing"
    );

    let settle2 = settle_live_episode(&mut engine, &mut session, &owned2, WHAT);
    assert!(
        !engine.refresh_queue.keys().any(|pid| owned2.contains(pid)),
        "{WHAT}: the head request completes"
    );
    assert_no_episode_loss(&engine, WHAT);
    assert_eq!(
        engine.loader.loader_arms, 256,
        "{WHAT}: the admitted head consumes no loader ticket"
    );
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets still 1..=256"
    );
    // The admitted head holds no loader context on either genuine
    // completion path: viewless (P3 probationary completion at full
    // capacity, the expected path with 256 owned views resident) or an
    // exploratory view. Either way no ticket was spent (arms still 256).
    match engine.view_table.views.iter().find(|view| view.pid() == head_pid) {
        None => println!("t8: {WHAT}: head completed viewlessly (P3 probationary, no ticket)"),
        Some(view) => assert!(
            engine.loader_registry.ids_for_view(view.id()).is_empty(),
            "{WHAT}: the admitted head holds no loader context"
        ),
    }

    population.release2_and_wait_ledgers(WHAT);
    engine
        .drain_discovery(&mut session)
        .expect("post-admission drain");
    let _post_settle = settle_live_episode(&mut engine, &mut session, &owned2, WHAT);
    for child in &population.children {
        if child.role == "head" {
            continue;
        }
        let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
        assert_eq!(
            ledgers.len(),
            2,
            "{WHAT}: {} emits both bursts",
            child.pid()
        );
        assert!(
            ledgers.iter().all(|ledger| ledger.complete),
            "{WHAT}: {} ledgers complete",
            child.pid()
        );
    }
    let serial_delta = engine
        .refresh_queue
        .last_serial_for_test()
        .saturating_sub(serial_before);
    let passes_end = engine.pressure.pressure_service_passes;
    let attempts_end = engine.pressure.pressure_attempts;
    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: unparked: PASS: head admitted with zero loss, 256 tickets intact; serial_delta={serial_delta} arm_ticks={} admit_ticks={} passes={passes_end} attempts={attempts_end} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle1.ticks,
        settle2.ticks,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}
