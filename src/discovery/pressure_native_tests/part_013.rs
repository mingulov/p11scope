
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
    const WHAT: &str = "t8-twin";
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let fixtures = FixtureBuild::compile_all("twin");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("twin", WHAT);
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

    // Burst 1 must be pure-owned: any ambient EXEC would park against the
    // filling map and spend work the armed checkpoint forbids. The cgroup
    // scope gates ambient EXECs at event time, so the gate below is a
    // scope-leak detector, not a noise lottery.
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

    // The armed checkpoint: 256 live obligations, exactly 256 arms, zero
    // loss. Passes and attempts are observations only here: the cgroup
    // scope admits no ambient EXEC to park, so they reflect owned-only
    // service (the positive tolerates the same); only the deferral's own
    // deltas pin zero transactions/attempts.
    assert_eq!(engine.loader.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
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
    twin_census(&engine, &owned, "armed", WHAT);

    // One extra drain+service tick for lagging requests: the refill needs
    // an empty map, and a request dispatched in the settle's last drain
    // may still need one service. The cgroup scope admits no ambient, so
    // anything more than one tick of lag — residue or fresh loss — refuses
    // the cell as a scope leak. No extended drain loop: under System scope
    // extra drains only extend storm exposure, and the single tick keeps
    // the twin and the control identical here.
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
    twin_census(&engine, &owned, "lagged", WHAT);

    // Phase 2: refill the request map through the same consumed-request
    // seam the unit twin uses. The obligations are genuinely live: real
    // pids, real views, real loader contexts from the settled capture.
    for pid in &owned {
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

    // Dispatch the head batch DIRECTLY through the production dispatch,
    // exactly as the unit twin does: the apply wrapper's trailing
    // inventory tick would begin FIFO service (retire churn) before the
    // deferral is observed. No nested ring pull can run here: with
    // every candidate blocked, no service pass runs to invoke the
    // collector, so the batch in hand is the whole input.
    let passes_before_dispatch = engine.pressure.pressure_service_passes;
    let attempts_before_dispatch = engine.pressure.pressure_attempts;
    let scans_before_dispatch = engine.turnover.deep_scans;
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
    twin_census(&engine, &owned2, "dispatched", WHAT);

    // The twin predicates, mirroring the unit twin on genuine records.
    //
    // Controller ruling (r5, on r3 PARTIAL 62dd42525): the superseded
    // refuse-on-full pins (truncated 1, dropped 1, explicit loss) are
    // re-cut to the approved design section 5.2 defer-not-drop contract
    // (owner 3a2): the all-blocked head defers — no truncation, no
    // dropped age, one unfinished row — and later service ticks admit
    // it. The negative control below pins that the deferral is neither
    // silent admission nor silent loss.
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "{WHAT}: the all-blocked head defers without truncation"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished")
            .count(),
        1,
        "{WHAT}: the all-blocked head defers into one unfinished row"
    );
    assert!(
        !head_service_state(&engine, head_pid, 0).requested,
        "{WHAT}: a deferred head leaves no request behind"
    );
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: a deferred head drops no age; it samples at admission"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason.contains("exceeded the bounded pending queue")),
        "{WHAT}: the deferral publishes one unfinished row: {:?}",
        engine.publish.counters.object_skips
    );
    // Negative control: deferral is neither silent admission nor silent
    // loss. At dispatch (no service has run yet) the head holds no view
    // and no loader ticket changed hands — the work is pending, visible
    // only in the one unfinished row above. (Service ticks later may
    // legitimately admit a tracking view for the head; what stays
    // deferred is its service: no request, no arming, no ticket.)
    assert!(
        head_viewless(&engine, head_pid),
        "{WHAT}: the deferred head holds no view before service"
    );
    assert_eq!(
        engine.loader.loader_arms, 256,
        "{WHAT}: the deferred head arms nothing before service"
    );
    assert_eq!(
        engine.turnover.deep_scans, scans_before_dispatch,
        "{WHAT}: the all-blocked deferral runs zero safe scans"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, attempts_before_dispatch,
        "{WHAT}: no selection was ever attempted"
    );
    assert_eq!(
        engine.pressure.pressure_service_passes, passes_before_dispatch,
        "{WHAT}: the deferral runs no service transaction"
    );
    // No capacity reset: every obligation survives identical.
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: all 256 contexts survive"
    );
    let contexts_after: BTreeMap<u32, Vec<u16>> = engine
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
    assert_eq!(
        contexts_after, contexts_before,
        "{WHAT}: all 256 live contexts survive the deferral identical"
    );
    assert_no_ambient_arms(&engine, &owned2, WHAT);
    for view in &engine.view_table.views {
        if owned.contains(&view.pid()) {
            assert!(
                view.still_the_same(),
                "{WHAT}: retained pid {} stays live",
                view.pid()
            );
        }
    }
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "{WHAT}: the blocked pass queues no retirements"
    );

    // FIFO progress through ordinary service, driven deterministically:
    // a bounded run of forced full ticks. The force flag only runs the
    // production drain+tick when the ring is idle; the tick itself is
    // ordinary service (enumerate, scan, retire, rescan, rearm), the same
    // tick ambient bursts would trigger, minus storm-timing flakiness.
    //
    // Only progress, the sticky unfinished row and the head's eventual
    // admission are pinned here. The map is deliberately NOT pinned
    // empty: at live-256 the post-retirement
    // rescan systematically defers (the initial scan phase consumes the
    // tick quantum scan-until-expiry over the 256 refreshed views, and
    // retirement detaches add wall-time, so refilled requests are
    // retained while their contexts retire). Once the 256-request
    // rotation nears completion, later ticks may rearm retired owned
    // views through recycled loader slots (slots recycle under
    // pressure with fresh incarnations, per
    // `loader_registry_reuses_freed_slots_and_retires_contexts`; never
    // fresh IDs past 256; hosted traces rearm after near-empty ticks
    // and idle after fully drained ones). Whether rearm lands inside
    // the fixed 8-tick
    // window depends on the host-speed-dependent per-tick prefix, so
    // minted growth is ordinary service here, never a stall: each tick
    // carries a typed verdict (retire, steady, or ledger-proven rearm)
    // instead of a monotonic minted shape. The deterministic unit twin
    // drains
    // because its harness never expires the quantum; requiring
    // convergence here pinned an unachievable state (0 of 256 refilled
    // requests completed in 137s of ambient settling while 170
    // contexts retired). Progress is the serviced prefix advancing:
    // each running tick scans its next quantum-bound prefix, so scan
    // work grows and the live floor drops below the checkpoint.
    let minted_before_suffix = minted_ids(&engine).len();
    assert_eq!(
        minted_before_suffix, 256,
        "{WHAT}: the suffix starts with all 256 obligations live"
    );
    assert_eq!(
        engine.loader.loader_arms, 256,
        "{WHAT}: the suffix starts with no arming past the checkpoint"
    );
    let probation_before_suffix = engine.turnover.probationary_completions;
    let scans_before_suffix = engine.turnover.deep_scans;
    // At-capacity identity: the exact resident view set enters the
    // suffix here. A lost view is not a retirement: the per-tick
    // census fails on any membership change, so drops can never hide
    // as minted shrinkage. Identity carries each view's allocation
    // generation from the view log (numeric IDs recycle), so a
    // same-id replacement fails even with the pid unchanged.
    let views_before_suffix = suffix_tick_snapshot(&engine, Some(head_pid));
    assert_eq!(
        views_before_suffix.views.len(),
        256,
        "{WHAT}: the suffix starts with all 256 owned views resident"
    );
    assert!(
        views_before_suffix
            .views
            .iter()
            .all(|(_, _, generation)| *generation > 0),
        "{WHAT}: every suffix view was allocated through the view log"
    );
    assert!(
        views_before_suffix
            .views
            .iter()
            .all(|(_, pid, _)| owned.contains(pid)),
        "{WHAT}: every suffix view is an owned provider"
    );
    // Lossy arming failures file "live loader arming" skips; the
    // suffix must file none (deferred and unarmable outcomes file
    // nothing and stay allowed).
    let arming_skips_before_suffix = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live loader arming")
        .count();
    let mut minted_floor = minted_before_suffix;
    let mut tick_start = views_before_suffix.clone();
    // Admission latch: every head queue event replays in ledger
    // order through the shared post function (same one the scripted
    // tests drive). Service is proven only by a `Completed` record
    // for an exact lineage serial, never by absence, and never by an
    // escalation shed.
    let mut latch = HeadLatch::Unadmitted;
    for tick in 0..8u32 {
        engine
            .drain_discovery_shallow(&mut session, true)
            .unwrap_or_else(|error| panic!("{WHAT}: suffix drain {tick} failed: {error:#}"));
        engine
            .service_backlog_quantum(&mut session)
            .unwrap_or_else(|error| panic!("{WHAT}: suffix service {tick} failed: {error:#}"));
        // Per-tick census from typed engine state plus the tick's
        // ledger slices: every minted delta must balance against
        // successful prepares/removes, every prepare must target an
        // owned retired slot, and the owned view set must be
        // identical. The head may hold a tracking view (ruling), so
        // identity excludes it; the latch below governs its
        // admission (intake occupancy) and service (completion).
        let out = suffix_quantum_post(&engine, &owned, head_pid, &tick_start, &latch);
        latch = out.latch;
        let census = out.census;
        let verdict = out.verdict.unwrap_or_else(|reason| {
            // Failure-path-only blame: which resident views left or
            // joined, and the tick's view-log slice (bounded).
            let end_views = suffix_tick_snapshot(&engine, Some(head_pid)).views;
            let missing: Vec<_> =
                tick_start.views.difference(&end_views).take(8).collect();
            let extra: Vec<_> =
                end_views.difference(&tick_start.views).take(8).collect();
            let vlog = engine.view_log();
            let vslice = vlog.get(tick_start.viewlog_len..).unwrap_or(&[]);
            let vtail: Vec<_> = vslice.iter().rev().take(8).collect();
            panic!(
                "{WHAT}: suffix tick {tick}: {reason} \
                 (minted {}->{} prepares={} removes={} implicit={} failed={} foreign={} occupied={} \
                 resident_events={} stable={} balanced={} max_per_view={} head_arms={} \
                 map={}->{} rows={} admitted={} \
                 missing={missing:?} extra={extra:?} vlog_tail={vtail:?})",
                census.minted_before,
                census.minted_after,
                census.prepares_ok,
                census.removes_ok,
                census.implicit_retires,
                census.failed_attempts,
                census.foreign_prepares,
                census.occupied_prepares,
                census.resident_view_events,
                census.views_stable,
                census.views_balanced,
                census.max_contexts_per_view,
                census.head_arm_attempts,
                census.map_start,
                census.map_end,
                census.unfinished_rows,
                census.head_admitted,
            )
        });
        if let Some(violation) = out.latch_violation {
            panic!("{WHAT}: suffix tick {tick}: {}", violation.reason());
        }
        minted_floor = minted_floor.min(census.minted_after);
        tick_start = suffix_tick_snapshot(&engine, Some(head_pid));
        println!(
            "t8: {WHAT}: suffix tick {tick}: map={} views={} minted={} arms={} verdict={verdict:?} prepares={} removes={} implicit={} resident_events={} failed={} head_arms={} admit={} scans={} truncated={} dropped={} head_pid={head_pid}",
            engine.refresh_queue.len(),
            engine.view_table.views.len(),
            census.minted_after,
            engine.loader.loader_arms,
            census.prepares_ok,
            census.removes_ok,
            census.implicit_retires,
            census.resident_view_events,
            census.failed_attempts,
            census.head_arm_attempts,
            match latch {
                HeadLatch::Unadmitted => "-",
                HeadLatch::Admitted { .. } => "Q",
                HeadLatch::Serviced => "S",
            },
            engine.turnover.deep_scans,
            engine.intake.discovery_truncated,
            engine.newcomer.newcomer_ages.dropped_unknown
        );
    }
    assert!(
        minted_floor < minted_before_suffix,
        "{WHAT}: the suffix reached a live floor below the checkpoint (FIFO progress)"
    );
    assert!(
        engine.turnover.deep_scans > scans_before_suffix,
        "{WHAT}: the suffix performed scan work"
    );
    // The deferral is sticky: later service never erases the unfinished
    // row, and no loss count ever appears — the cgroup scope admits no
    // ambient newcomer to defer past the head's one, so the exact pins
    // stand: truncated and dropped stay 0 while the one unfinished row
    // persists. The exact-once pin stands above, taken before the suffix
    // ran.
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "{WHAT}: later service files no truncation"
    );
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: later service drops no age"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished")
            .count(),
        1,
        "{WHAT}: the one unfinished row persists across service"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live loader arming")
            .count(),
        arming_skips_before_suffix,
        "{WHAT}: the suffix files no loader arming loss"
    );
    // A dropped pass would degrade the service the latch judges
    // while leaving no queue record, so any dropped-pass row fails
    // the cell (no aggregate and no published gap).
    assert!(
        dropped_pass_total(&engine) == 0 && engine.newcomer.dropped_pass_gap.is_none(),
        "{WHAT}: the suffix files no dropped pass"
    );
    // At-capacity wait (negative control, part 2): all 256 owned
    // views stay resident (every owned child lives). Resident views
    // are not refresh-queue slots: ordinary service may complete
    // requests mid-suffix (Shape C), in which case the head's §5.2
    // retry legitimately admits below capacity and the latch above
    // carries it — the per-tick latch already judged every such
    // admission, so this boundary only pins the surviving end-state.
    // The P3 probationary probe gates on a queued request; with none
    // (or an accounted one) it files no completion: no ticket, no
    // loss. No arm-count pin here: suffix arming is owned-only rearm
    // through recycled slots (see
    // `loader_registry_reuses_freed_slots_and_retires_contexts`), pinned
    // per tick by the ledger verdicts above (every rearmed context
    // proven by a successful prepare onto a retired owned slot), so the
    // cumulative count legitimately grows past 256.
    assert_eq!(
        suffix_tick_snapshot(&engine, Some(head_pid)).views,
        views_before_suffix.views,
        "{WHAT}: the exact 256 resident views survive the suffix"
    );
    // The deferred head may hold a tracking view (ruling: tracking
    // is legitimate observer behaviour), but no ticketed or armed
    // service: unarmed, ticketless, with no loader delta and no arm
    // attempt; every head view stays arming-gated. A head request
    // admitted pre-kill is governed by the latch (intake occupancy
    // plus serviced-completion lineage), already judged every tick
    // above.
    println!("t8: {WHAT}: head latch at suffix end: {latch:?}");
    let head_service = head_service_state(&engine, head_pid, 0);
    assert_eq!(
        head_service.contexts, 0,
        "{WHAT}: the deferred head holds no loader context at capacity"
    );
    assert_eq!(
        head_service.arm_attempts, 0,
        "{WHAT}: no arm attempt targeted the deferred head at capacity"
    );
    assert!(
        head_service.all_gated,
        "{WHAT}: every head view stays arming-gated at capacity"
    );
    assert_eq!(
        engine.turnover.probationary_completions, probation_before_suffix,
        "{WHAT}: no probationary completion without a queued request"
    );
    assert_no_ambient_arms(&engine, &owned2, WHAT);
    for view in &engine.view_table.views {
        if owned2.contains(&view.pid()) {
            assert!(
                view.still_the_same(),
                "{WHAT}: serviced pid {} stays live",
                view.pid()
            );
        }
    }

    // Burst 2 ledgers post-admission independent calls; both bursts stay
    // complete and honest per child. No convergence settle follows: the
    // refilled map is not pinned empty (see the suffix above), so the
    // post drain only pulls ring leftovers before the ledger join.
    // The drain is production service, so it is one censused quantum:
    // the latch observes admission, completion and removal across it
    // exactly like a suffix tick. No uncensored window remains
    // between the last suffix tick and kill start.
    population.release2_and_wait_ledgers(WHAT);
    let gap_floor = engine.refresh_queue.refresh_ledger().len();
    engine
        .drain_discovery(&mut session)
        .expect("post-admission drain");
    let gap_out = gap_quantum_post(&engine, head_pid, gap_floor, &latch);
    latch = gap_out.latch;
    if let Some(violation) = gap_out.violation {
        match violation {
            ServiceQuantumViolation::Latch(v) => {
                panic!("{WHAT}: post-suffix drain: {}", v.reason())
            }
            ServiceQuantumViolation::Rows(reason) => {
                panic!("{WHAT}: post-suffix drain: {reason}")
            }
        }
    }
    println!("t8: {WHAT}: head latch after post-suffix drain: {latch:?}");
    assert!(
        dropped_pass_total(&engine) == 0 && engine.newcomer.dropped_pass_gap.is_none(),
        "{WHAT}: the post-suffix drain files no dropped pass"
    );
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

    // Eventual admission (the defer-not-drop liveness half): free one
    // map slot and the deferred head's request admits through the
    // ordinary newcomer window — proving the deferral was a wait, not
    // a drop. (Tracking views are not service: the head may already
    // hold one; admission here means its first request.) Runs after
    // the ledgers so the sacrificed child emitted both bursts; it is
    // removed from the population so the final teardown neither reaps
    // it twice nor waits on its gate.
    let truncated_before_kill = engine.intake.discovery_truncated;
    let exit_ended_before_kill = engine.loader.exit_ended_truncations;
    assert_ne!(
        population.children[0].role, "head",
        "{WHAT}: the sacrificed child is an owned provider, never the head"
    );
    let sacrificed = population.children[0].pid();
    assert_ne!(sacrificed, head_pid);
    let sacrifice_code = population.children[0].terminate(WHAT);
    assert_eq!(
        sacrifice_code, 0,
        "{WHAT}: sacrificed child {sacrificed} exits clean"
    );
    assert!(
        proc_reaped(sacrificed),
        "{WHAT}: sacrificed child {sacrificed} must reap"
    );
    population.children.remove(0);
    // Two-clock bound: only ticks where a worker batch is genuinely
    // pending on a running worker are exempt from the engine budget;
    // every other tick — including queued retirements or rejected keys
    // without a pending batch — counts against ONE 30-tick budget from
    // the kill, never reset. A refused batch fails at once. The
    // worker-pending wait is bounded in wall time derived from the
    // batch's own link total, not by an arbitrary constant. Each tick
    // still services the retained refilled requests, and the head's
    // newcomer window only survives the tick quantum once that service
    // lightens (service may also rearm retired owned views through
    // recycled slots, which legitimately grows the arm count past 256 —
    // only the head's own deferral is pinned below). The loop exits
    // at first admission sighting normally, or at proven service
    // when pre-admitted (budget end carrying the sticky row); every
    // other exit is a bound failure.
    //
    // A tick that starts behind an in-flight global native retirement
    // does no engine work by design: the pending batch owns the whole
    // candidate boundary until the worker has actually closed its links.
    // Such a tick returns in microseconds while the kernel detach takes
    // hundreds of milliseconds, so it is not an admission opportunity:
    // each counted tick first waits out the actual close, within the
    // same settle deadline the episode settles use.
    let kill_instant = Instant::now();
    let dropped_before_kill = engine.newcomer.newcomer_ages.dropped_unknown;
    let probation_before_kill = engine.turnover.probationary_completions;
    // Admission is head SERVICE (first request), not view appearance:
    // a tracking view for the deferred head is legitimate observer
    // behaviour (ruling). The latch carried through suffix and gap
    // already judged every pre-kill quantum, so this leg starts from
    // its state (no gap: child termination runs no engine service).
    let pre_kill_admitted = !matches!(latch, HeadLatch::Unadmitted);
    if pre_kill_admitted {
        println!("t8: {WHAT}: head request admitted pre-kill; the leg pins post-admission service");
    }
    let mut admitted_tick = None;
    let mut engine_ticks = 0u32;
    let mut worker_pending_ticks = 0u32;
    let mut link_total = 0usize;
    let mut waits = RetirementWaits::default();
    let mut kill_floor = engine.refresh_queue.refresh_ledger().len();
    for tick in 0u32.. {
        // Sampled before the wait: the wait drains the ticket, so a
        // post-wait sample is always false and the freed-slot input
        // below would be dead.
        let ticket_before = engine.retire.pending_global_retirement.is_some();
        let tick_wait =
            wait_for_global_retirement(&mut engine, &mut session, &mut waits, tick, WHAT);
        engine
            .drain_discovery_shallow(&mut session, true)
            .unwrap_or_else(|error| panic!("{WHAT}: admission drain {tick} failed: {error:#}"));
        engine
            .service_backlog_quantum(&mut session)
            .unwrap_or_else(|error| panic!("{WHAT}: admission service {tick} failed: {error:#}"));
        // The provider-free head never arms (gated views attempt
        // nothing): any loader context on it, on any tick, is a
        // ticket spent where none is owed; any attributed arm record
        // is an ungated attempt, whatever its outcome kind.
        let head_service = head_service_state(&engine, head_pid, 0);
        assert_eq!(
            head_service.contexts, 0,
            "{WHAT}: the head holds no loader context at tick {tick}"
        );
        assert_eq!(
            head_service.arm_attempts, 0,
            "{WHAT}: no arm attempt targeted the head at tick {tick}"
        );
        assert!(
            head_service.all_gated,
            "{WHAT}: every head view stays arming-gated at tick {tick}"
        );
        // Admission and service through the shared post function
        // (same one the scripted tests drive): intake occupancy
        // judges admission, serviced-completion lineage judges
        // service.
        let freed_slot =
            slot_freed_this_tick(ticket_before, engine.retire.pending_global_retirement.is_some());
        let kill_out = kill_quantum_post(&engine, head_pid, kill_floor, &latch, freed_slot);
        latch = kill_out.latch;
        if let Some(violation) = kill_out.violation {
            match violation {
                ServiceQuantumViolation::Latch(v) => {
                    panic!("{WHAT}: kill tick {tick}: {}", v.reason())
                }
                ServiceQuantumViolation::Rows(reason) => {
                    panic!("{WHAT}: kill tick {tick}: {reason}")
                }
            }
        }
        kill_floor = engine.refresh_queue.refresh_ledger().len();
        let ticket = engine.retire.pending_global_retirement.as_ref();
        if link_total == 0
            && let Some(total) = ticket.and_then(|ticket| ticket.link_total_for_test())
        {
            link_total = total;
        }
        let phase = freed_slot_wait_phase(FreedSlotWaitState {
            ticket_present: ticket.is_some(),
            batch: ticket.and_then(|ticket| ticket.batch_status_for_test()),
            worker_running: session.cleanup_worker_running_for_test(),
            retirements_queued: !engine.retire.pending_retirements.is_empty(),
            rejected_keys_queued: !engine.retire.pending_rejected_keys.is_empty(),
        });
        let elapsed_ms = u64::try_from(kill_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        println!(
            "t8: {WHAT}: admission tick {tick}: map={} views={} head_req={} freed={} phase={phase:?} engine={engine_ticks} worker_pending={worker_pending_ticks} links={link_total} close_ms={elapsed_ms} minted={} truncated={} close_wait={tick_wait:?} close_waits_total={:?}",
            engine.refresh_queue.len(),
            engine.view_table.views.len(),
            engine.refresh_queue.contains_key(&head_pid),
            freed_slot,
            minted_ids(&engine).len(),
            engine.intake.discovery_truncated,
            waits,
        );
        match phase {
            FreedSlotWaitPhase::Refused => {
                // Let the engine poll once more so its barrier files the
                // quarantine row for this refusal, then fail on it.
                engine
                    .service_backlog_quantum(&mut session)
                    .unwrap_or_else(|error| panic!("{WHAT}: refusal service failed: {error:#}"));
                assert!(
                    engine.publish.counters.object_skips.iter().any(|skip| skip.subject
                        == "global native retirement"
                        && skip.reason
                            == "original static ownership remains uncertain; replacement admission is blocked"),
                    "{WHAT}: a refused batch files its quarantine row"
                );
                panic!("{WHAT}: the freed slot's batch refused at tick {tick}");
            }
            FreedSlotWaitPhase::WorkerPending => {
                worker_pending_ticks += 1;
                // Behind the barrier the engine runs no service, so no
                // probationary completion can happen (a tracking view
                // may legitimately exist; arming is pinned every tick
                // above).
                assert_eq!(
                    engine.turnover.probationary_completions, probation_before_kill,
                    "{WHAT}: no probationary completion while the worker is pending"
                );
                assert_eq!(
                    engine.newcomer.newcomer_ages.dropped_unknown, dropped_before_kill,
                    "{WHAT}: no age is dropped while the worker is pending"
                );
                assert!(
                    engine
                        .intake.discovery_truncated
                        .saturating_sub(engine.loader.exit_ended_truncations)
                        <= truncated_before_kill.saturating_sub(exit_ended_before_kill),
                    "{WHAT}: worker-pending truncation growth stays exit-explained"
                );
                let bound_ms = u64::try_from(link_total)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(SINGLE_LINK_CLOSE_MS)
                    .saturating_mul(FREED_SLOT_CLOSE_MARGIN)
                    .max(FREED_SLOT_CLOSE_FLOOR_MS);
                assert!(
                    elapsed_ms < bound_ms,
                    "{WHAT}: the worker close exceeded its derived bound (links={link_total} close_ms={elapsed_ms} bound_ms={bound_ms})"
                );
            }
            FreedSlotWaitPhase::Engine => {
                engine_ticks += 1;
                assert!(
                    engine_ticks <= 30,
                    "{WHAT}: the deferred head's request admits within 30 engine ticks of the freed slot"
                );
            }
        }
        // Exit at first sight normally (admission observed); when
        // pre-admitted, at service completion (request drained) or at
        // budget end carrying the sticky row (controller ruling).
        // Exit at first admission sighting normally; when
        // pre-admitted, at proven service — or at budget end carrying
        // the sticky row (the final pin below re-checks it).
        if kill_should_exit(&latch, pre_kill_admitted) {
            admitted_tick = Some(tick);
            break;
        }
        if kill_budget_exit(pre_kill_admitted, engine_ticks) {
            admitted_tick = Some(tick);
            break;
        }
    }
    if pre_kill_admitted {
        println!(
            "t8: {WHAT}: head request admitted pre-kill; kill leg observed {engine_ticks} engine and {worker_pending_ticks} worker-pending ticks ({link_total} links)"
        );
    } else {
        println!(
            "t8: {WHAT}: head request admitted after {engine_ticks} engine and {worker_pending_ticks} worker-pending ticks ({link_total} links)"
        );
    }
    println!("t8: {WHAT}: final head latch: {latch:?}");
    assert!(
        dropped_pass_total(&engine) == 0 && engine.newcomer.dropped_pass_gap.is_none(),
        "{WHAT}: the kill leg files no dropped pass"
    );
    // The leg exits only on observed admission (sight, service, or
    // carried pre-admission): an Unadmitted latch here means the
    // exit fired before any admission was ever witnessed.
    assert!(
        !matches!(latch, HeadLatch::Unadmitted),
        "{WHAT}: the kill leg exits only after head admission"
    );
    assert!(
        admitted_tick.is_some(),
        "{WHAT}: the head request admits in the suffix or the kill leg"
    );
    let head_service = head_service_state(&engine, head_pid, 0);
    assert_eq!(
        head_service.contexts, 0,
        "{WHAT}: the admitted head holds no loader context"
    );
    assert_eq!(
        head_service.arm_attempts, 0,
        "{WHAT}: no arm attempt targeted the admitted head"
    );
    assert!(
        head_service.all_gated,
        "{WHAT}: every admitted head view stays arming-gated"
    );
    // No cumulative arm-count pin here: servicing the retained
    // refilled requests may rearm retired owned views through recycled
    // slots (3c), so the cumulative arm count legitimately grows past
    // 256. The head-service pins above (no ticket, no attributed arm
    // record, every view gated) prove the head itself took no
    // ticketed or armed service — its queued request is the
    // accounted admission above; the no-ambient-arms check below
    // proves no one else did.
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: the kill leg drops no age"
    );
    assert_eq!(
        engine.intake.discovery_truncated - truncated_before_kill,
        engine.loader.exit_ended_truncations - exit_ended_before_kill,
        "{WHAT}: any kill-leg truncation growth is exit-explained"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished")
            .count(),
        1,
        "{WHAT}: the one unfinished row persists across the kill leg"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live loader arming")
            .count(),
        arming_skips_before_suffix,
        "{WHAT}: the kill leg files no loader arming loss"
    );
    assert_no_ambient_arms(&engine, &owned2, WHAT);
    let serial_delta = engine
        .refresh_queue
        .last_serial_for_test()
        .saturating_sub(serial_before);
    let passes_end = engine.pressure.pressure_service_passes;
    let attempts_end = engine.pressure.pressure_attempts;
    let arms_end = engine.loader.loader_arms;
    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: twin: PASS: 1 deferral, sticky unfinished row, FIFO progress (minted 256->{minted_floor}), 256 contexts survive deferral, head request admitted; serial_delta={serial_delta} arm_ticks={} suffix_ticks=8 passes={passes_end} attempts={attempts_end} arms={arms_end} inter_drain_max={:?} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle1.ticks,
        settle1.inter_drain_max,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}
