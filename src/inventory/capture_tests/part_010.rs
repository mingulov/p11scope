
/// C5.7 (Sol F4): a quiet capture's slow collection cannot grow the held
/// batches without bound. Empty quanta charge zero records but each batch
/// shell costs memory, so past the batch bound the ticks drain nothing
/// (the ring keeps the rest) — otherwise every 10 ms tick would add one
/// more batch shell for the whole collection.
#[test]
fn quiet_collection_holds_at_most_the_batch_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    // `records_per_service` stays 0: a quiet capture drains empty quanta.
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let bound = windows().held_batches;
    for _ in 0..20_000 {
        started.collecting_tick(true);
        assert!(
            started.held.len() <= bound,
            "quiet collection holds {} batches",
            started.held.len()
        );
    }
    assert_eq!(
        LaneWindows::PROVISIONAL.held_batches,
        65_536,
        "the shell budget pins the default"
    );
}

/// C5.7 (Sol F4): the batch bound engages like the record bound — past
/// it the ticks drain nothing (the ring keeps the rest, and the kernel
/// counts what it cannot hold) — and staging with the pass frees it.
#[test]
fn collection_ticks_hold_at_most_the_batch_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let windows = LaneWindows {
        held_batches: 3,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..5 {
        started.collecting_tick(true);
        assert!(started.held.len() <= 3, "{}", started.held.len());
    }
    let services = |log: &Log| {
        log.borrow()
            .iter()
            .filter(|entry| *entry == "service")
            .count()
    };
    // Three empty quanta, then nothing: the ring keeps the rest.
    assert_eq!(services(&log), 3);
    assert_eq!(started.held.len(), 3);
    assert_eq!(started.held_records, 0, "empty quanta charge zero records");
    assert!(!entries(&log).contains(&"stage:lifecycle".to_string()));
    started.after_pass(&mut scene);
    assert_eq!(scene.staged_lifecycle.len(), 4, "three held, one serviced");
    // Staging frees the bound.
    started.collecting_tick(true);
    assert_eq!(services(&log), 5);
}

/// C5.7: one collection tick drains quantum after quantum while each stops
/// at its record bound (the ring still holds more), until the held bound
/// stops it; the last quantum takes only the room left.
#[test]
fn a_collection_tick_drains_full_quanta_until_the_held_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.records_per_service = 1000;
    let windows = LaneWindows {
        held_records: 600,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.collecting_tick(true);
    // 256 + 256 + the 88 records of room left.
    let services = entries(&log)
        .iter()
        .filter(|entry| *entry == "service")
        .count();
    assert_eq!(services, 3);
    assert_eq!((started.held_records, started.tally.records), (600, 600));
}

/// D1: an INFO burst spread over a slow collection drains tick by
/// tick into held batches. Staged plus counted loss plus the ring
/// remainder equals produced, and loss is zero within the held cap.
/// The staged sequence pins the order: the ticks' held batches in
/// drain order, then the pass's fresh quantum.
#[test]
fn d1_collecting_ticks_drain_info_bursts_without_ring_loss() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..50 {
        started.capture.arrive_info(20);
        started.collecting_tick(true);
    }
    started.after_pass(&mut scene);
    let staged: usize = scene.staged_info_records.iter().sum();
    let capture = &started.capture;
    assert_eq!(capture.info_produced, 1000);
    assert_eq!(staged, 1000, "every arrival stages: {staged}");
    assert_eq!(
        capture.info_ring_loss, 0,
        "no ring loss within the held cap"
    );
    assert_eq!(
        staged as u64 + capture.info_ring_loss + capture.info_ring.len() as u64,
        capture.info_produced,
        "staged plus loss plus ring remainder equals produced"
    );
    let mut sequence = vec![20usize; 50];
    sequence.push(0);
    assert_eq!(
        scene.staged_info_records, sequence,
        "held batches in drain order, then the fresh quantum"
    );
}

/// D1 over-cap twin: a burst past the shared held-record cap stops
/// the tick drain at the cap; the ring keeps what it holds and the
/// overflow is counted exactly.
#[test]
fn d1_info_overflow_past_the_held_cap_is_counted_exactly() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let windows = LaneWindows {
        held_records: 100,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..50 {
        started.capture.arrive_info(20);
        started.collecting_tick(true);
    }
    started.after_pass(&mut scene);
    let staged: usize = scene.staged_info_records.iter().sum();
    let capture = &started.capture;
    // Five ticks hold 20 records each, then the shared record cap
    // stops the drain; the 400-record ring keeps 400 and drops 500;
    // the pass stages the 100 held plus a fresh 256-quantum.
    assert_eq!(capture.info_produced, 1000);
    assert_eq!(staged, 356, "held plus the fresh quantum: {staged}");
    assert_eq!(capture.info_ring_loss, 500, "the exact counted overflow");
    assert_eq!(
        staged as u64 + capture.info_ring_loss + capture.info_ring.len() as u64,
        capture.info_produced,
        "staged plus loss plus ring remainder equals produced"
    );
}

/// D1: INFO the ticks held stages after the terminal witnesses,
/// ahead of the terminal cut. One held row is witness-bound: its
/// caller settles only in the terminal witness, so it binds when
/// staged after it (NB1) and refuses with `info_caller_unavailable`
/// when staged before.
#[test]
fn d1_stop_stages_held_info_before_the_terminal_cut() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    // The first pass reads no rows; the stop's terminal witness
    // settles the caller's binding, and the held INFO row below
    // names it.
    lane.reads.push_back(Vec::new());
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Pass 1, manually: discover + admit + attach the fixture (like
    // run()'s first pass), without consuming the stop's witness row,
    // so the binding still settles only in the terminal witness.
    let job = scene.collector();
    let catalog = match job {
        CollectJob::Legacy { job: run, .. } => run().expect("fixture catalog collects"),
        _ => unreachable!("the scene collects legacy"),
    };
    let collected = CollectedPass::Legacy(Ok(Box::new(catalog)));
    scene
        .apply(collected, started.identity(), now_ns())
        .expect("pass applies");
    started.extend_targets(&mut scene);
    scene.commit(false).expect("pass commits");
    started.after_pass(&mut scene);
    let endpoint = started.capture.attached[0].id.0;
    let bound = info_record_bytes(
        INFO_KIND_TOKEN,
        &scripted_token_struct(),
        endpoint,
        TICKET,
        1,
        3,
        0,
    );
    let mut arrivals = vec![bound];
    arrivals.extend(std::iter::repeat_n([0xAB; 176], 29));
    started.capture.arrive_info_records(arrivals);
    started.collecting_tick(true);
    started.collecting_tick(true);
    let stop = started
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    let _stopped = loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut scene, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(stopped) => break stopped,
        }
    };
    assert_eq!(
        scene.staged_info_records,
        [0, 30, 0],
        "the pass quantum, the held batch, then the terminal cut: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, true],
        "only the terminal cut marks terminal: {:?}",
        scene.staged_info_terminal
    );
    let (_, observations) = scene.coordinator.provider_info_snapshot();
    assert_eq!(
        observations.tokens.len(),
        1,
        "the witness-bound row binds: {:?}",
        observations.tokens
    );
    assert_eq!(observations.tokens[0].slot, 3);
    assert_eq!(
        observations.gaps.caller_unavailable, 0,
        "no caller-unavailable refusal: {:?}",
        observations.gaps
    );
}

/// D1: the blocking stop stages tick-held INFO ahead of its
/// terminal cut, like the cooperative stop.
#[test]
fn d1_blocking_stop_stages_held_info_before_its_terminal_cut() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut scene);
    started.capture.arrive_info(30);
    started.collecting_tick(true);
    let _stopped = started.stop(&mut scene, &|| false);
    assert_eq!(
        scene.staged_info_records,
        [0, 30, 0],
        "the pass quantum, the held batch, then the terminal cut: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, true],
        "only the terminal cut marks terminal: {:?}",
        scene.staged_info_terminal
    );
}

/// D1: lifecycle and INFO shells share the held-batches cap in
/// both directions: either side stops once their combined shells
/// reach it.
#[test]
fn d1_lifecycle_and_info_share_the_batch_cap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let windows = LaneWindows {
        held_batches: 3,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Tick 1 holds a lifecycle shell and an INFO shell; tick 2 holds
    // one more lifecycle shell while INFO skips; tick 3 holds
    // nothing: three shells are held.
    for _ in 0..3 {
        started.capture.arrive_info(20);
        started.collecting_tick(true);
    }
    assert_eq!(started.held.len(), 2, "lifecycle stops at the shared cap");
    assert_eq!(started.held_info.len(), 1, "INFO stops at the shared cap");
    assert_eq!(started.held_info[0].records.len(), 20);
    started.after_pass(&mut scene);
    let staged: usize = scene.staged_info_records.iter().sum();
    assert_eq!(staged, 60, "20 held plus the fresh 40-quantum: {staged}");
    let capture = &started.capture;
    assert_eq!(capture.info_ring_loss, 0);
    assert_eq!(
        staged as u64 + capture.info_ring_loss + capture.info_ring.len() as u64,
        capture.info_produced,
    );
}

/// NB5: the retained-loop hold quantum respects the combined
/// lifecycle-plus-INFO shells: with the batch cap already held in
/// INFO, it drains nothing; with room, it drains one lifecycle
/// quantum.
#[test]
fn hold_native_quantum_skips_when_info_holds_the_batch_cap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let windows = LaneWindows {
        held_batches: 1,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // One INFO shell held (as a collection tick would): a batch the
    // content rule actually retains, not an empty shell the tick
    // would have dropped.
    let mut held = InfoBatch::empty(started.capture.domain);
    held.malformed = 1;
    held.complete = false;
    assert!(
        super::NativeLane::<ScriptedLane>::info_quantum_holds(&held),
        "the test's held batch passes the content rule"
    );
    started.held_info.push(held);
    let rows = started.windows.discovery_records;
    let deadline = Instant::now() + Duration::from_secs(60);
    assert!(
        !hold_native_quantum(&mut started, rows, deadline),
        "the combined shells already reach the cap"
    );
    assert!(started.held.is_empty(), "nothing drains past the cap");
    // Healthy twin: with room, one lifecycle quantum drains.
    started.held_info.clear();
    started.held_records = 0;
    assert!(
        hold_native_quantum(&mut started, rows, deadline),
        "room drains one quantum"
    );
    assert_eq!(started.held.len(), 1);
}

/// D1: ticks on a quiet capture service the INFO ring but hold no
/// batches: empty complete quanta stay out of the held cap, so the
/// lifecycle bounds behave exactly as before.
#[test]
fn d1_quiet_ticks_hold_no_info_batches() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let serviced = started.capture.info_windows.borrow().len();
    for _ in 0..5 {
        started.collecting_tick(true);
    }
    assert_eq!(
        started.capture.info_windows.borrow().len(),
        serviced + 5,
        "every tick services the INFO ring"
    );
    assert!(
        started.held_info.is_empty(),
        "empty quanta hold no INFO shells"
    );
}

/// C5.7 (review M-1): collection-time drains are counted like any other:
/// their records, a failed quantum (which also grants a recovery rescan),
/// and they stage with the pass. `observation.lifecycle` is public, so
/// each field is pinned.
#[test]
fn collection_time_drains_are_counted_and_a_failed_one_grants_a_rescan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.records_per_service = 3;
    lane.failed_services = HashSet::from([2]);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Service 1 drains 3 records; service 2 fails (its 3 records still
    // count as dequeued) and ends the tick; service 3 drains 3 more.
    started.collecting_tick(true);
    started.collecting_tick(true);
    started.collecting_tick(true);
    assert_eq!(
        started.tally,
        LifecycleTally {
            records: 9,
            failed_quanta: 1,
            ..LifecycleTally::default()
        }
    );
    assert!(started.take_recovery_rescan(), "a failed quantum is a loss");
    started.after_pass(&mut scene);
    assert_eq!(scene.staged_lifecycle.len(), 4, "three held, one serviced");
}

/// FB-R5 (review M-1): a malformed-record rise is a loss: counted, and it
/// grants a recovery rescan; an unchanged count grants nothing.
#[test]
fn a_malformed_record_rise_is_counted_and_grants_a_rescan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.malformed = VecDeque::from([0, 2, 2]);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut scene);
    assert!(!started.take_recovery_rescan());
    started.after_pass(&mut scene);
    assert_eq!(started.tally.malformed, 2);
    assert!(started.take_recovery_rescan());
    started.after_pass(&mut scene);
    assert!(
        !started.take_recovery_rescan(),
        "no rescan follows a rescan"
    );
    started.after_pass(&mut scene);
    assert!(!started.take_recovery_rescan(), "no new loss, no new grant");
    assert_eq!(started.tally.malformed, 2);
}

/// Runs the scripted lane under `clock`; the stop is `stop_after` scans.
fn run_clocked(
    scene: &mut Scene,
    lane: ScriptedLane,
    stop_after: usize,
    interval: Duration,
    deadline: Duration,
) -> Stopped<ScriptedLane> {
    let started = NativeLane::start(lane, scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let scans = {
        let log = Rc::clone(&scene.log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= stop_after;
    let clock = LoopClock {
        deadline: Some(Instant::now() + deadline),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(scene, Some(started), &clock, &mut |_, _| Ok(()))
        .unwrap()
        .unwrap()
}

/// FB-R5: a lifecycle loss starts the next pass at once (a recovery
/// rescan) instead of waiting out the interval; the tally counts the loss
/// and the rescan. Without the rescan the hour-long interval holds the
/// second pass past the deadline.
#[test]
fn a_lifecycle_loss_starts_the_next_pass_at_once() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([4]);
    let stopped = run_clocked(
        &mut scene,
        lane,
        2,
        Duration::from_secs(3600),
        Duration::from_secs(3),
    );
    assert_eq!(stopped.summary.passes, 2);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (4, 1),
        "{tally:?}"
    );
    // Every quantum the lane drained is counted (none carried records).
    assert_eq!(tally.records, 0);
}

/// FB-R5 (review M-1 N1): one loss grants one rescan for the whole run; a
/// steady loss count never re-arms it, so later passes keep the interval.
#[test]
fn one_loss_grants_one_recovery_rescan_for_the_run() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([4]);
    let stopped = run_clocked(
        &mut scene,
        lane,
        5,
        Duration::ZERO,
        Duration::from_secs(600),
    );
    assert_eq!(stopped.summary.passes, 5);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (4, 1),
        "{tally:?}"
    );
}

/// Review L-2: `recovery_rescans` counts passes that started; a rescan
/// granted just before the stop never ran and is not counted.
#[test]
fn a_rescan_granted_before_the_stop_is_not_counted() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([4]);
    let stopped = run_clocked(
        &mut scene,
        lane,
        1,
        Duration::from_secs(3600),
        Duration::from_secs(600),
    );
    assert_eq!(stopped.summary.passes, 1);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (4, 0),
        "{tally:?}"
    );
}

/// FB-R5, the bound: a recovery rescan is never followed by another, so a
/// host that loses records on every pass rescans early at most every
/// second pass; a later loss after a normal pass is granted again.
#[test]
fn recovery_rescans_never_follow_each_other() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([1, 2, 3, 4, 5]);
    lane.records_per_service = 2;
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let mut granted = Vec::new();
    for _ in 0..5 {
        started.after_pass(&mut scene);
        let grant = started.take_recovery_rescan();
        if grant {
            started.begin_recovery_rescan();
        }
        granted.push(grant);
    }
    assert_eq!(granted, [true, false, true, false, true]);
    let stopped = started.stop(&mut scene, &|| false);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (5, 3),
        "{tally:?}"
    );
    let services = entries(&log)
        .iter()
        .filter(|entry| *entry == "service")
        .count() as u64;
    assert_eq!(tally.records, 2 * services);
    assert_eq!((tally.malformed, tally.failed_quanta), (0, 0));
}

/// C5.7: a worker that panics resumes its panic on the loop's thread
/// (never a silent empty pass), and its value otherwise crosses back.
#[test]
fn the_collection_worker_hands_back_its_value_or_its_panic() {
    let mut ticks = 0;
    assert_eq!(
        collect_off_thread(|| 7, Duration::from_millis(1), &mut || ticks += 1),
        7
    );
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        collect_off_thread(
            || -> u32 { panic!("scripted collection panic") },
            Duration::from_millis(1),
            &mut || {},
        )
    }))
    .unwrap_err();
    assert_eq!(
        panic.downcast_ref::<&str>().copied(),
        Some("scripted collection panic")
    );
}

// ---- C5.11: backend selection and disclosure --------------------------------

mod backend_selection {
    use super::*;
    use crate::attach::{AttachWay, LoadingForMulti};
    use std::sync::Arc;

    /// A second try watches the cgroup of the first, also when another one has its
    /// name by then.
    #[test]
    fn a_second_try_keeps_the_cgroup_that_was_opened() {
        let tree = tempfile::tempdir().unwrap();
        let selected = tree.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        let saved = crate::scope::cgroup(&selected).unwrap();
        let crate::attach::Scope::Cgroup { dir: original, .. } = &saved else {
            unreachable!()
        };
        let original = Arc::clone(original);
        let scope = CaptureScope::cgroup(saved).unwrap();
        let way = AttachWay::for_test(AttachBackend::Multi, &scope.hook_scope());
        let (prepared, way) = way
            .start(|way| {
                let CaptureScope::Cgroup(cgroup) = scope.clone_for_prepare()? else {
                    panic!("scope changed")
                };
                if way.backend() == AttachBackend::Multi {
                    std::fs::rename(&selected, tree.path().join("held-original")).unwrap();
                    std::fs::create_dir(&selected).unwrap();
                    return Err(anyhow!("scripted").context(LoadingForMulti("entry".into())));
                }
                Ok(cgroup)
            })
            .unwrap();
        assert!(Arc::ptr_eq(&original, prepared.root()));
        assert_eq!(way.scope_filter(), Some("bpf-cgroup"));
        assert_eq!(way.backend(), AttachBackend::Singles);
    }

    /// The security review's rule at the facade: a PID-scoped Multi
    /// capture needs the proven kernel pid filter. Unprivileged, the probe
    /// cannot run, so the refusal names the filter before anything loads.
    #[test]
    fn a_pid_scoped_multi_capture_needs_the_proven_kernel_pid_filter() {
        use crate::attach::capture::{CaptureScope, InventoryCapture, caller_budget};
        if crate::attach::kernel_multi_pid_filter().is_ok() {
            return; // privileged on a fixed kernel: the privileged cells cover it
        }
        let budget = crate::capacity::InventoryBudget::new(4, 32).unwrap();
        let pin = crate::process::PidPin::open(std::process::id()).unwrap();
        let error = InventoryCapture::prepare_for_proof(
            CaptureScope::Pid(pin),
            budget,
            caller_budget(budget, 2).unwrap(),
            AttachBackend::Multi,
            false,
        )
        .err()
        .expect("a PID-scoped Multi capture was prepared without the pid filter");
        assert!(
            format!("{error:#}").contains("kernel pid filter"),
            "{error:#}"
        );
    }
}
