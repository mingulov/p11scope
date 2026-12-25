
/// The committed operator gap reasons for unsettled native-capture
/// retirement, in stage order.
fn retirement_gap_reasons(scene: &Scene) -> Vec<String> {
    scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native capture retirement unsettled")
        .map(|gap| gap.reason.clone())
        .collect()
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// classic stop whose links detached but whose scrub is still
/// pending reports the completed detach in the operator gap — never
/// the still-attached warning — beside the pending scrub.
#[test]
fn classic_stop_with_completed_detach_and_pending_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Pending { cleared: 41 };
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// classic stop whose links detached but whose scrub failed reports
/// the completed detach with the concrete scrub cause in the
/// operator gap — never the still-attached warning.
#[test]
fn classic_stop_with_completed_detach_and_failed_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub cause survives the stop: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        gaps[0].contains("cells broke"),
        "the gap carries the concrete scrub cause: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Drives one cooperative stop to its `Stopped`, then commits the
/// staged terminal disclosures like the classic stop does.
fn drive_cooperative_stop(scene: &mut Scene, lane: ScriptedLane) -> Stopped<ScriptedLane> {
    let started = NativeLane::start(lane, &mut *scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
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
    let stopped = loop {
        steps += 1;
        assert!(steps <= 100_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut *scene, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                std::thread::sleep(Duration::from_millis(1));
            }
            NativeStopProgress::Stopped(stopped) => break stopped,
        }
    };
    scene.commit(false).unwrap();
    stopped
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// cooperative stop whose links detached but whose scrub is still
/// pending reports the completed detach in the operator gap — never
/// the still-attached warning — beside the pending scrub.
#[test]
fn cooperative_stop_with_completed_detach_and_pending_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Pending { cleared: 41 };
    let stopped = drive_cooperative_stop(&mut scene, lane);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// cooperative stop whose links detached but whose scrub failed
/// reports the completed detach with the concrete scrub cause in
/// the operator gap — never the still-attached warning.
#[test]
fn cooperative_stop_with_completed_detach_and_failed_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let stopped = drive_cooperative_stop(&mut scene, lane);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub cause survives the stop: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        gaps[0].contains("cells broke"),
        "the gap carries the concrete scrub cause: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): an unsettled
/// stop whose detach never completed keeps the existing
/// still-attached warning in the operator gap.
#[test]
fn unconfirmed_detach_keeps_the_still_attached_warning_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("did not detach"),
        "unconfirmed detach reads as a detach timeout: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("may still be attached"),
        "the unconfirmed-detach warning stays: {}",
        gaps[0]
    );
}

/// ...and over a cleanup that retained links: the ownership
/// transfer alone does not make a terminal cut.
#[test]
fn retained_link_cleanup_cuts_info_without_terminal_mark() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.dirty_cleanup = true;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&false),
        "a cut over retained links never marks terminal: {:?}",
        scene.staged_info_terminal
    );
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "a retained-link cut never claims retirement"
    );
}

/// F9 mid-apply cancellation: a stop landing during apply latches
/// before the pass's native half — no new target extension or
/// successor admission starts — while the applied pass still commits,
/// publishes, and owned-drains. The joiner would admit on a second
/// scan, proving no second pass runs.
#[test]
fn mid_apply_cancellation_skips_extension_and_successor_mint_but_preserves_applied_data() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.source.spawn(8, 800);
    scene.joiner = Some((8, 800, 2));
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // The stop fires as soon as the first apply logs "scan": during
    // the apply, before its native half.
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 1;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut pass_publications = 0;
    let stopped = run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => {
                    scene.note("publish:pass");
                    pass_publications += 1;
                }
                Publish::Retiring {
                    attached, budget, ..
                } => scene.note(format!(
                    "publish:retiring {attached} {}",
                    budget.as_millis()
                )),
                Publish::Stop { .. } => scene.note("publish:stop"),
            }
            Ok(())
        },
    )
    .unwrap()
    .expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 1, "the in-flight pass still runs");
    assert_eq!(pass_publications, 1, "the applied pass is published");
    let captured = entries(&log);
    assert_eq!(
        captured.iter().filter(|entry| *entry == "scan").count(),
        1,
        "no second pass starts after the stop: {captured:?}"
    );
    assert_eq!(
        captured
            .iter()
            .filter(|entry| entry.starts_with("extend["))
            .count(),
        1,
        "only the startup extend runs: {captured:?}"
    );
    assert!(
        !captured.iter().any(|entry| entry == "take_target_delta"),
        "no target delta is taken after the stop: {captured:?}"
    );
    assert_eq!(
        captured.iter().filter(|entry| *entry == "commit").count(),
        2,
        "the applied pass commits, then the stop's terminal commit runs: {captured:?}"
    );
    assert!(
        captured.iter().any(|entry| entry == "publish:stop"),
        "the stop still publishes: {captured:?}"
    );
    assert!(
        captured.iter().any(|entry| entry == "begin_stop"),
        "retirement still begins: {captured:?}"
    );
    // The applied incarnation stands; the joiner never admits.
    let _ = scene.caller(PID);
    assert_eq!(
        scene.coordinator.adapter().len(),
        1,
        "no successor or joiner mints after the stop"
    );
    assert_eq!(
        scene.coordinator.adapter().live_id(8),
        None,
        "the second-scan joiner never admits"
    );
}

/// P1-2: a stop that lands after pass-0 collection completes keeps the
/// completed collection as scan-only data — modules and callers are
/// shown, counts read "not attached", and the gap names the stop —
/// instead of discarding into "0 callers" plus `no complete
/// collection pass`. Only attaching after the stop stays blocked: no
/// target extension, no successor collection.
#[test]
fn stop_latched_after_pass0_collection_keeps_scan_only_modules_and_callers() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // The stop fires once pass-0 collection has started ("collect" is
    // noted on the loop thread before the worker runs): after the
    // collection completes, before any apply — the busy-host shape.
    let seen_collect = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().any(|entry| entry == "collect")
    };
    let stop = move || seen_collect();
    let clock = LoopClock {
        deadline: None,
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut pass_publications = 0;
    let outcome = run_classic_finalizing(
        &mut scene,
        Some(started),
        &clock,
        None,
        &mut |scene: &mut Scene, point| {
            if matches!(point, Publish::Pass { .. }) {
                scene.note("publish:pass");
                pass_publications += 1;
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none(), "exit 0 is preserved");
    assert_eq!(
        pass_publications, 1,
        "the completed collection publishes once"
    );
    assert!(
        outcome.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert_eq!(
        scene.coordinator.adapter().len(),
        1,
        "the caller is shown, not 0"
    );
    assert!(
        scene.coordinator.registry().modules().count() >= 1,
        "modules are shown"
    );
    assert_eq!(
        scene.coverage(),
        UseCoverage::Unknown(UnknownReason::NotAttached),
        "counts read not attached"
    );
    assert!(
        scene
            .gap_subjects()
            .iter()
            .any(|subject| subject == "stopped before attach"),
        "the gap names the stop: {:?}",
        scene.gap_subjects()
    );
    // Only attaching after the stop stays blocked.
    let captured = entries(&log);
    assert!(
        !captured.iter().any(|entry| entry == "take_target_delta"),
        "no target delta is taken after the stop: {captured:?}"
    );
    assert_eq!(scene.scans, 1, "no successor collection starts");
}

#[test]
fn cgroup_lane_startup_and_terminal_reads_preserve_explicit_coverage() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.scope_coverage = CaptureScopeCoverage::Cgroup;
    let (stopped, _) = run(&mut scene, lane, 2);
    assert_eq!(
        scene.coverage(),
        UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven)
    );
    assert_eq!(
        stopped.capture.scope_coverage(),
        CaptureScopeCoverage::Cgroup
    );
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
}

/// The stop summary carries the run's drain high-water (the terminal
/// sweep folds in with every pass drain); a lane that sampled nothing
/// reports none.
#[test]
fn the_stop_summary_carries_the_drain_high_water() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // The largest fill comes first and a smaller one after it, so only a
    // maximum (not the last report) reads 777.
    lane.drain_high_water_bytes = vec![Some(777), None, Some(50)];
    let (stopped, _) = run(&mut scene, lane, 1);
    let services = log
        .borrow()
        .iter()
        .filter(|entry| *entry == "service")
        .count();
    assert!(services >= 3, "the script must be consumed: {services}");
    assert_eq!(stopped.summary.lifecycle_high_water_bytes, Some(777));

    let log = Log::default();
    let mut scene = Scene::new(&log);
    let (stopped, _) = run(&mut scene, ScriptedLane::new(&log), 1);
    assert_eq!(stopped.summary.lifecycle_high_water_bytes, None);
}

/// Invariant 1 end to end: the roots activate before the first scan and
/// the activating receipt is forwarded, so the caller the first pass admits
/// is inside exec coverage and its first-pass row binds at stop. Activating
/// after the scan, or dropping the activating receipt, leaves the row an
/// `exec_coverage_gap` instead.
#[test]
fn a_row_of_the_first_pass_binds_because_activation_precedes_the_scan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    let (_, _) = run(&mut scene, lane, 1);
    let census = scene.coordinator.registry().witness_census().clone();
    assert_eq!(
        (census.rows, census.bound, census.pending),
        (1, 1, 0),
        "{census:?}"
    );
    assert_eq!(census.unbound.get(&UnboundReason::ExecCoverageGap), None);
    // C7 C4: the scripted row carries a first-sight count, so the
    // bound edge reads `counted`.
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { .. }),
        "{:?}",
        scene.coverage()
    );
}

/// P1-2: live publication is stamped after refresh+commit: a count that
/// rose during the pass reads RecentlyObserved at its own pass's
/// publication, never Quiet from a presentation clock older than the
/// read. Driven through the actual loop with the production publish
/// timestamp (no artificial presentation time); the read delay separates
/// scan-start from rows-read by milliseconds, deterministically.
#[test]
fn a_rising_count_reads_recently_observed_at_its_own_pass_publication() {
    use crate::inventory_present::{Activity, Presentation};
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Pass 1 witnesses the row (first-sight count 1); pass 2's refresh
    // raises it to 6.
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.reads.push_back(Vec::new());
    lane.refreshes.push_back(Vec::new());
    lane.refreshes.push_back(vec![CountSpec {
        endpoint: 0,
        ticket: TICKET,
        exec: 1,
        count: 6,
    }]);
    lane.read_delay = Duration::from_millis(2);
    let started_ns = now_ns();
    let pass_log = Rc::clone(&scene.log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let scans = move || {
        pass_log
            .borrow()
            .iter()
            .filter(|entry| *entry == "scan")
            .count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut observed: Vec<(u64, Option<u64>, Activity)> = Vec::new();
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            if let Publish::Pass { now_ns, .. } = point {
                let presentation = Presentation::capture(
                    &scene.coordinator,
                    "s",
                    started_ns,
                    now_ns,
                    scene.coordinator.passes(),
                );
                let caller = scene.caller(PID);
                let edge = presentation
                    .edges
                    .iter()
                    .find(|edge| edge.caller == caller)
                    .expect("pid 7 has its edge");
                observed.push((now_ns, edge.entry_last_seen_ns, edge.activity));
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(observed.len(), 2, "{observed:?}");
    // Pass 1's row is still horizon-pending at its publication (both
    // horizons must strictly cover the read): no entry last-seen yet.
    assert_eq!(observed[0].1, None, "{:?}", observed[0]);
    // Pass 2 decides the row and stages the rise to 6: production
    // ordering (publication at or after the read) and a rise that reads
    // recently observed at its own publication.
    let (publish_ns, last_seen, activity) = &observed[1];
    let last_seen = last_seen.expect("the decided rise has an entry last-seen");
    assert!(
        *publish_ns >= last_seen,
        "publication {publish_ns} precedes its read {last_seen}"
    );
    assert_eq!(
        *activity,
        Activity::RecentlyObserved,
        "a rise during the pass reads recently observed at its publication"
    );
}

/// Invariant 4.2: the terminal read is staged before the coverage ends, so a
/// watch runs until that read's clean instant (capped at the terminal
/// drain's start), not the pass before.
#[test]
fn a_watch_ends_at_the_terminal_read_staged_before_coverage_ends() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 2);
    // Reads: pass 1, pass 2, terminal, last.
    let stamps = stopped.capture.read_stamps.clone();
    assert_eq!(stamps.len(), 4, "{stamps:?}");
    let UseCoverage::WatchedNoUse { since_ns, until_ns } = scene.coverage() else {
        panic!("{:?}", scene.coverage());
    };
    assert!(since_ns < stamps[1], "watched from the attaches on");
    // The terminal read's clean instant, capped at the start of the full
    // lifecycle drain right before it (`lifecycle_proven_ns`): past the
    // pass-2 read, never past the terminal read.
    let until = until_ns.expect("frozen");
    assert!(
        stamps[1] < until && until <= stamps[2],
        "{until} {stamps:?}"
    );
}

/// Invariant 4.6: Finish decides what the last read left waiting (no later
/// lifecycle drain covers it): nothing stays pending, and the row reads
/// `evidence_incomplete`, never bound.
#[test]
fn finish_decides_the_rows_the_last_read_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Pass 1 and the terminal read report nothing; the last read one row.
    lane.reads.extend([
        Vec::new(),
        Vec::new(),
        vec![RowSpec {
            endpoint: 1,
            tgid: PID,
            ticket: TICKET,
        }],
    ]);
    run(&mut scene, lane, 1);
    let census = scene.coordinator.registry().witness_census().clone();
    assert_eq!((census.rows, census.pending), (1, 0), "{census:?}");
    assert_eq!(
        census.unbound.get(&UnboundReason::EvidenceIncomplete),
        Some(&1),
        "{census:?}"
    );
}

/// Invariant 2.3: what an extend deferred is resubmitted ahead of the next
/// delta, so the module is attached on the next pass and then watched.
#[test]
fn deferred_endpoints_are_resubmitted_on_the_next_pass() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.defer_next = 1;
    let (stopped, _) = run(&mut scene, lane, 3);
    let extends: Vec<String> = entries(&log)
        .into_iter()
        .filter(|entry| entry.starts_with("extend["))
        .collect();
    assert_eq!(
        extends,
        ["extend[]", "extend[0,1]", "extend[1]", "extend[]"]
    );
    assert_eq!(stopped.summary.attached, 2);
    assert!(
        matches!(scene.coverage(), UseCoverage::WatchedNoUse { .. }),
        "{:?}",
        scene.coverage()
    );
}

/// Invariant 4.1 (F9): a stop requested before the first pass (a signal
/// during activation) runs zero passes: the host gate latches before any
/// scan, and the owned stop drain still runs.
#[test]
fn a_stop_requested_during_startup_runs_zero_passes() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &|| true,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_secs(600),
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let stopped = run_classic(&mut scene, Some(started), &clock, &mut |_, _| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(stopped.summary.passes, 0);
    let log = entries(&log);
    assert!(
        !log.iter()
            .any(|entry| entry == "scan" || entry == "collect"),
        "{log:?}"
    );
    assert!(
        log.iter().any(|entry| entry == "end_capture_coverage"),
        "{log:?}"
    );
    assert!(log.iter().any(|entry| entry == "begin_stop"), "{log:?}");
    assert_eq!(scene.coordinator.passes(), 0);
}

/// Invariant 5: retirement past its budget reads unsettled with a gap; the
/// read, Finish and commit still run, and the capture is handed back for a
/// drop after the output.
#[test]
fn a_missed_retirement_budget_reads_unsettled_with_a_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("{:?}", stopped.summary.retirement);
    };
    // Two endpoints attached: the 200 ms base and 50 ms for each.
    assert_eq!(stopped.summary.attached, 2);
    assert!(reason.contains("did not detach within 300 ms"), "{reason}");
    assert_eq!(stopped.summary.retirement.label(), "unsettled");
    assert!(
        scene
            .gap_subjects()
            .contains(&"native capture retirement unsettled".to_string()),
        "{:?}",
        scene.gap_subjects()
    );
    let log = entries(&log);
    let tail: Vec<&str> = log.iter().rev().take(5).rev().map(String::as_str).collect();
    assert_eq!(
        tail,
        [
            // Keymeta Task 7 (spec §17.4): the terminal INFO drain
            // stages before the domain finishes.
            "stage:info",
            "stage:finish",
            "gap:native capture retirement unsettled",
            "commit",
            "publish:stop"
        ]
    );
    // The cut over unsettled retirement stays provisional (never
    // terminal) and carries retired=false; the retirement gap above
    // carries the outcome instead.
    assert_eq!(scene.staged_info_terminal.last(), Some(&false));
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "an unsettled terminal cut never claims retirement"
    );
    assert!(!stopped.capture.retired);
}

/// The entries between the retiring notice and the end of coverage: the
/// terminal reads.
fn terminal_reads(log: &[String]) -> Vec<&str> {
    let from = log
        .iter()
        .position(|e| e.starts_with("publish:retiring"))
        .unwrap();
    let to = log
        .iter()
        .position(|e| e == "end_capture_coverage")
        .unwrap();
    log[from + 1..to]
        .iter()
        .map(String::as_str)
        .filter(|e| *e != "service" && *e != "stage:lifecycle")
        .collect()
}

/// C5.2 closure I-1: stop drains the lifecycle ring completely right
/// before the terminal read and forwards each quantum before the coverage
/// ends, so a loss still in the ring is seen before the watch freezes.
#[test]
fn a_stop_drains_the_lifecycle_ring_before_the_terminal_read() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // The pass reads once; then two quanta stop at their record bound.
    lane.undrained_after_reads = Some((1, 2));
    run(&mut scene, lane, 1);
    let log = entries(&log);
    let from = log
        .iter()
        .position(|e| e.starts_with("publish:retiring"))
        .unwrap();
    let to = log
        .iter()
        .position(|e| e == "end_capture_coverage")
        .unwrap();
    assert_eq!(
        log[from + 1..to]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "service",
            "stage:lifecycle",
            "service",
            "stage:lifecycle",
            "service",
            "stage:lifecycle",
            "read",
            "stage:witness"
        ]
    );
}

/// C5.1 carry (C5.2 review): a bounded terminal read that stops mid-sweep
/// proves no clean instant, so stop keeps reading (each read staged before
/// the coverage ends) until a CALLER_USE sweep completes.
#[test]
fn a_stop_keeps_reading_until_the_terminal_sweep_completes() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; reads 2 and 3 stop mid-sweep, read 4 completes.
    lane.partial_reads.extend([2, 3]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(
        terminal_reads(&entries(&log)),
        [
            "read",
            "stage:witness",
            "read",
            "stage:witness",
            "read",
            "stage:witness"
        ]
    );
    assert_eq!(stopped.capture.read_stamps.len(), 5);
}
