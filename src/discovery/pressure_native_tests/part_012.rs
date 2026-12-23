
/// The genuine live256 positive episode (Tasks 1+2): 255 retained
/// provider children plus the eligible late owner plus one genuine
/// fresh EXEC head, all real native processes. Burst 1 warms every
/// provider table and ledgers the old calls; the burst is then collected
/// from the kernel ring (every key traces to an actual DISCOVERY record,
/// the head is last by hook clock, and any ambient EXEC in the burst
/// refuses the cell); the episode runs the nonempty late-provider rescan,
/// physical publication and loader rearm (ticket 256), admits the
/// original head, and settles with zero unexplained loss; burst 2
/// ledgers post-admission independent calls.
///
/// Former known limit (lane-A runtime, 2026-10-19, fixed by waiter-
/// driven eviction): the 256-view capacity is shared with ambient in
/// System scope, so reconcile used to evict unadmitted owned views faster
/// than pressure admitted them; the viewless requests stranded and the
/// rotation stalled. The cell now converges (14-tick settle) and runs in
/// the privileged campaign; see the T8 report.
///
/// Cgroup-scoped by determinism, not by product need (the 257 cell's
/// pattern): under System scope ambient EXECs share the burst batch,
/// so batch purity is host-churn luck and any unrelated host exec
/// refuses the cell. The engine paths are scope-independent, so the
/// episode pins the identical admission with the ambient lottery
/// removed; the REFUSED gate below stays as a scope-leak detector.
#[test]
#[ignore = "privileged: live BPF 256-request pressure episode; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live256_genuine_episode_admits_late_then_head() {
    const WHAT: &str = "t8-live256";
    assert_privileged_lane(WHAT);
    assert_eq!(
        MAX_PENDING_REFRESH, 256,
        "the request map holds exactly 256 keys"
    );
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let fixtures = FixtureBuild::compile_all("live256");
    let late_path = fixtures.late.clone();
    let hints = vec![fixtures.early.clone(), fixtures.late.clone()];
    let cgroup = OwnedCgroup::create("live256", WHAT);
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

    // Capture first, then the population: 255 retained plus the late
    // owner, READY, then the head after a hook-clock separation.
    //
    // Born inside the scope: the test moves itself in, spawns the wave
    // there (every EXEC in scope), then moves itself back out. No tick
    // runs on this path, so enumeration only ever sees the wave.
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    // Armed before any fallible step: a panic below still vacates the
    // cgroup, so the directory removes instead of littering root-owned.
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    assert!(
        cgroup.members(WHAT).contains(&this),
        "{WHAT}: the test must spawn from inside the cgroup"
    );
    let wave_start = Instant::now();
    let mut population = Population::spawn_on(
        fixtures,
        RETAINED_CHILDREN,
        LIVE_REPEAT,
        true,
        false,
        Some(LIVE_REPEAT2),
    );
    assert_eq!(population.children.len(), RETAINED_CHILDREN + 1);
    std::thread::sleep(Duration::from_millis(500));
    let head_pid = population.spawn_head(WHAT);
    let owned = population.pids();
    assert_eq!(owned.len(), RETAINED_CHILDREN + 2);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    assert_eq!(
        cgroup.members(WHAT),
        owned,
        "{WHAT}: the cgroup holds exactly the 257 owned pids"
    );
    let wave_elapsed = wave_start.elapsed();
    // Nothing drained yet: the whole burst is genuinely pending.
    assert_eq!(
        engine.loader.loader_arms, 0,
        "{WHAT}: no arming before the first drain"
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "{WHAT}: no requests before the first drain"
    );
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "{WHAT}: no backlog before the first drain"
    );

    // Release 1 first: burst 1 warms every provider table (cold tables
    // publish nothing) and ledgers the old independent calls.
    let release1_start = Instant::now();
    population.release_and_wait_ledgers();
    let release1_elapsed = release1_start.elapsed();

    // Collect the burst without applying: the construction proof comes
    // from genuine kernel records, never from spawn order.
    let serial_before = engine.refresh_queue.last_serial_for_test();
    let scans_before = engine.turnover.deep_scans;
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: burst collect failed: {error:#}"));
    assert_eq!(malformed, 0, "{WHAT}: the burst batch must be clean");
    let owned_execs: BTreeMap<u32, u64> = records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && owned.contains(&record_pid(record)))
        .map(|record| (record_pid(record), record.hook_ts_ns))
        .collect();
    assert_eq!(
        owned_execs.len(),
        owned.len(),
        "{WHAT}: every owned pid produced a genuine EXEC (got {} of {})",
        owned_execs.len(),
        owned.len()
    );
    let ambient_execs = ambient_exec_pids(&records, &owned);
    assert!(
        ambient_execs.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the burst batch ({ambient_execs:?}); refuses the cell as a scope leak"
    );
    let head_ts = owned_execs[&head_pid];
    let max_ts = *owned_execs.values().max().unwrap();
    assert_eq!(
        head_ts, max_ts,
        "{WHAT}: REFUSED: the head EXEC is not last by hook clock (scheduling race); rerun"
    );
    println!(
        "t8: {WHAT}: burst collected: {} records, 257 owned EXECs, head last by hook clock",
        records.len()
    );

    // Apply the burst and settle the episode; then release gate 2 so
    // burst 2 ledgers post-admission independent calls.
    let apply_start = Instant::now();
    engine
        .apply_discovery_batch(&mut session, records, malformed)
        .unwrap_or_else(|error| panic!("{WHAT}: burst apply failed: {error:#}"));
    let settle = settle_live_episode(&mut engine, &mut session, &owned, WHAT);
    let apply_elapsed = apply_start.elapsed();
    population.release2_and_wait_ledgers(WHAT);
    let post_start = Instant::now();
    engine
        .drain_discovery(&mut session)
        .expect("post-admission drain");
    let _post_settle = settle_live_episode(&mut engine, &mut session, &owned, WHAT);
    let post_elapsed = post_start.elapsed();

    // Task 1: the construction. A service pass only runs when a head
    // parks at a full map, so passes >= 1 with 257 owned EXECs, zero
    // ambient EXECs and zero refusals proves exactly 256 genuine queued
    // keys behind the parked head.
    assert!(
        engine.pressure.pressure_service_passes >= 1,
        "{WHAT}: the episode must run at least one service pass"
    );
    assert!(
        engine.refresh_queue.last_serial_for_test() - serial_before >= owned.len() as u64,
        "{WHAT}: every owned EXEC queued (serial delta {})",
        engine.refresh_queue.last_serial_for_test() - serial_before
    );
    // Task 2: exact tickets on owned pids only, one of them for the late
    // process, head 0. Which one is open: arms that a frame puts off may be
    // made after those of the next processes.
    assert_eq!(engine.loader.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
    assert_arms_are_whole(&engine, WHAT);
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    let late_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == population.late_pid)
        .map(ProcessView::id)
        .unwrap();
    assert_eq!(
        engine.loader_registry.ids_for_view(late_view).len(),
        1,
        "{WHAT}: the late process is armed"
    );
    if let Some(head_view) = engine.view_table.views.iter().find(|view| view.pid() == head_pid) {
        assert!(
            engine
                .loader_registry
                .ids_for_view(head_view.id())
                .is_empty(),
            "{WHAT}: the admitted head holds no loader context"
        );
    }
    // Task 2: nonempty late rescan, physical publication, zero loss.
    assert!(
        engine.turnover.deep_scans > scans_before,
        "{WHAT}: the late rescan is nonempty"
    );
    assert_module_joined(&engine, population.late_pid, &late_path, WHAT);
    assert_module_joined(
        &engine,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_slots_target(&engine, &["early.so", "late.so"], WHAT);
    assert_no_episode_loss(&engine, WHAT);
    assert!(
        engine.pressure.pressure_episode.is_none(),
        "{WHAT}: the episode settles clean"
    );
    assert!(
        !engine.pressure.pressure_rotation_pending,
        "{WHAT}: no rotation outlives the episode"
    );

    // Old/new independent calls: both bursts complete and honest per
    // child, every TARGET joined to its own process's live maps.
    for child in &population.children {
        let text = child.log_text();
        if child.role == "head" {
            assert_eq!(
                parse_targets(&text).len(),
                0,
                "{WHAT}: the head emits no TARGET"
            );
            continue;
        }
        let ledgers = parse_provider_ledgers(&text, WHAT);
        assert_eq!(
            ledgers.len(),
            2,
            "{WHAT}: {} emits both bursts",
            child.pid()
        );
        assert_eq!(
            (ledgers[0].burst, ledgers[1].burst),
            (1, 2),
            "{WHAT}: {} bursts number 1 then 2",
            child.pid()
        );
        for ledger in &ledgers {
            assert_eq!(ledger.pid, child.pid());
            assert!(
                ledger.complete,
                "{WHAT}: {} burst {} ledger complete",
                child.pid(),
                ledger.burst
            );
        }
        assert!(
            ledgers[0]
                .functions
                .iter()
                .all(|(_, attempts, successful)| (*attempts, *successful)
                    == (LIVE_REPEAT as u64, LIVE_REPEAT as u64)),
            "{WHAT}: {} old calls honest",
            child.pid()
        );
        assert!(
            ledgers[1]
                .functions
                .iter()
                .all(|(_, attempts, successful)| (*attempts, *successful)
                    == (LIVE_REPEAT2 as u64, LIVE_REPEAT2 as u64)),
            "{WHAT}: {} new post-admission calls honest",
            child.pid()
        );
        let want = if child.role == "late" {
            maps_triple(child.pid(), "late.so", WHAT)
        } else {
            maps_triple(child.pid(), "early.so", WHAT)
        };
        for target in parse_targets(&text) {
            assert_eq!(
                (target.major, target.minor, target.ino),
                want,
                "{WHAT}: TARGET joins the owner's provider"
            );
        }
    }

    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: live256: PASS: 256 keys + head admitted, tickets 256 owned-only, zero loss; wave={wave_elapsed:?} release1={release1_elapsed:?} apply+settle={apply_elapsed:?} post={post_elapsed:?} ticks={} inter_drain_max={:?} pending_hw={} requested_hw={} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle.ticks,
        settle.inter_drain_max,
        settle.pending_high_water,
        settle.requested_high_water,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}

/// Cgroup-scope sensitivity probe: out-of-scope EXECs never enter the
/// batch while an in-scope non-owned EXEC is still flagged. One owned
/// sleeper, one in-cgroup ambient sleeper (excluded from the owned
/// set) and one out-of-cgroup sleeper (spawned after the move-out)
/// exec under a cgroup-scoped capture; the batch must hold exactly the
/// two in-scope EXECs, and the ambient gate must flag exactly the
/// ambient one. Fast sleeper stimulus (no LEDGERs, no pressure
/// episode); pins the scope-leak detector's sensitivity for the
/// cgroup-scoped episode cells — the fixed gate is not blind, just
/// deaf to unrelated hosts.
#[test]
#[ignore = "privileged: live BPF cgroup-scope sensitivity probe; run as root with --ignored --test-threads=1 under the privileged lane"]
fn cgroup_scope_probe_flags_in_scope_ambient_only() {
    const WHAT: &str = "scope-probe";
    assert_privileged_lane(WHAT);
    let sleep_bin = ["/usr/bin/sleep", "/bin/sleep"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{WHAT}: no sleep binary to spawn"));

    // One hint keeps discovery shaped like production (the quota
    // cell's shape); nothing maps it, so nothing arms. The batch is
    // collected but never applied: EXEC delivery is the whole probe.
    let fixtures = FixtureBuild::compile_all("scope-probe");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("scopeprobe", WHAT);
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

    // Owned + ambient born inside; unrelated born outside after move-out.
    let spawn_sleeper = |what: &str| {
        Command::new(&sleep_bin)
            .arg("30")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap_or_else(|error| panic!("{WHAT}: spawn {what} sleeper: {error}"))
    };
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    let mut owned_child = spawn_sleeper("owned");
    let owned_pid = owned_child.id();
    let mut ambient_child = spawn_sleeper("in-scope ambient");
    let ambient_pid = ambient_child.id();
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    let owned: BTreeSet<u32> = [owned_pid].into_iter().collect();
    assert_eq!(
        cgroup.members(WHAT),
        [owned_pid, ambient_pid]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        "{WHAT}: the cgroup holds exactly the two sleepers"
    );
    let mut unrelated_child = spawn_sleeper("unrelated");
    let unrelated_pid = unrelated_child.id();

    // All three EXECs land in the ring before the collect; every
    // sleeper is still asleep then, so no pid can be reused.
    std::thread::sleep(Duration::from_secs(2));
    for (label, child) in [
        ("owned", &mut owned_child),
        ("ambient", &mut ambient_child),
        ("unrelated", &mut unrelated_child),
    ] {
        assert!(
            child
                .try_wait()
                .expect("try_wait on probe sleeper")
                .is_none(),
            "{WHAT}: the {label} sleeper is still asleep at collect"
        );
    }
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: probe collect failed: {error:#}"));
    assert_eq!(malformed, 0, "{WHAT}: the probe batch must be clean");
    let exec_pids: BTreeSet<u32> = records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC)
        .map(record_pid)
        .collect();
    assert!(
        exec_pids.contains(&owned_pid),
        "{WHAT}: the owned EXEC is collected"
    );
    assert!(
        exec_pids.contains(&ambient_pid),
        "{WHAT}: the in-scope ambient EXEC is collected (the gate is not blind)"
    );
    assert!(
        !records
            .iter()
            .any(|record| record_pid(record) == unrelated_pid),
        "{WHAT}: the unrelated EXEC never enters the batch"
    );
    assert_eq!(
        ambient_exec_pids(&records, &owned),
        vec![ambient_pid],
        "{WHAT}: the gate flags exactly the in-scope ambient"
    );

    for child in [&mut owned_child, &mut ambient_child, &mut unrelated_child] {
        child.kill().ok();
        child.wait().ok();
    }
    drop(session);
    drop(engine);
    drop(fixtures);
    cgroup.remove(WHAT);
    println!("scope-probe: PASS: in-scope ambient flagged, unrelated filtered");
}

/// The all-blocked fail-control (deterministic, unprivileged): the
/// twin's exact map shape — 256 consumed requests through the same
/// `request_refresh_consumed` seam — minus the live contexts. With
/// blocking broken (no view holds a loader context anywhere), the held
/// head's episode must SELECT an eligible entry instead of ruling the
/// snapshot out: the lowest-pid entry is selected, nothing is ruled out
/// without an attempt, and no deferral is recorded. This proves the
/// twin's deferral pins per-entry blockedness: make every entry eligible
/// and the verdict flips from defer-once to select. The mirror half
/// (all entries ineligible, no selection, deferred once) stays pinned by
/// the deterministic unit twin and the live twin on genuine records.
/// No capture runs here: selection reads only the request map, the view
/// list and the loader registry, so an empty engine plus the seam-fed
/// map is the whole precondition. The head record is synthesized (this
/// is not the live path) and carries only the fields the episode and
/// protection readers consult.
#[test]
fn pressure_all_blocked_fail_control_selects_eligible() {
    const WHAT: &str = "t8-fail-control";
    let mut engine = Engine::empty();
    assert!(
        engine.view_table.views.is_empty(),
        "{WHAT}: the fail-control starts viewless"
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: the fail-control mints nothing"
    );
    for offset in 0..MAX_PENDING_REFRESH {
        let pid = FAKE_PID_FLOOR + offset as u32;
        assert!(
            engine.request_refresh_consumed(pid, Some(1_000 + offset as u64)),
            "{WHAT}: request {offset} consumes"
        );
    }
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "{WHAT}: the map is full"
    );
    assert!(
        engine
            .refresh_queue
            .values()
            .all(|request| request.owner.is_none()),
        "{WHAT}: every entry is ownerless (blocking broken)"
    );
    let head_pid = 6_000_000u32;
    let head = QueuedDiscoveryRecord {
        record: DiscoveryRecord {
            hook_ts_ns: u64::MAX,
            pid_tgid: (u64::from(head_pid) << 32) | u64::from(head_pid),
            table_ptr: 0,
            interface_flags: 0,
            pointers: [0; DISCOVERY_POINTERS],
            kind: DISCOVERY_KIND_EXEC,
            case_id: 0,
            interface_index: 0,
            name_class: 0,
            status_flags: 0,
            usable_n: 0,
            pointers_attempted: 0,
            completed_prefix: 0,
            version_major: 0,
            version_minor: 0,
            selection_version_class: 0,
            reserved_zero: [0; 1],
            symbol_id: 0,
            announced_count: 0,
            reserved_tail_zero: [0; 4],
            send_signal_rc: 0,
            return_rv: 0,
            request_flags: 0,
            binding_id: 0,
        },
        terminal_owner: None,
        terminal_exports: Vec::new(),
    };
    engine.pressure_episode_begin(&head);
    let episode = engine
        .pressure.pressure_episode
        .as_ref()
        .expect("{WHAT}: the held head opens an episode");
    assert_eq!(
        episode.snapshot.len(),
        MAX_PENDING_REFRESH,
        "{WHAT}: the episode snapshots the full map"
    );
    let protection = engine.pressure_protection_for(std::slice::from_ref(&head), &[]);
    assert!(
        !protection.block_all,
        "{WHAT}: a plain EXEC head narrows its protection"
    );
    let selection = engine
        .pressure_select_next(&protection)
        .expect("{WHAT}: an eligible entry is selected (blocking broken)");
    assert_eq!(
        selection.pid, FAKE_PID_FLOOR,
        "{WHAT}: selection takes the lowest eligible pid"
    );
    assert!(
        engine
            .pressure.pressure_episode
            .as_ref()
            .is_some_and(|episode| episode.ruled_out.is_empty()),
        "{WHAT}: nothing is ruled out without an attempt"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "{WHAT}: no deferral without all-blocked"
    );
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: no dropped newcomer without all-blocked"
    );
}
