
#[test]
fn joint_lane_stop_suffix_names_every_rearm_refusal_cause() {
    use crate::inventory_semantics::RunningRearmRefusal;
    // Every recorded re-arm refusal renders its plain clause in
    // the stop gap; the bound alone renders the count sentence.
    for (refusal, clause) in [
        (
            RunningRearmRefusal::Consumed,
            "the refusal came from outside the audited pass",
        ),
        (
            RunningRearmRefusal::NotTransient,
            "the refusal was permanent, not transient",
        ),
        (
            RunningRearmRefusal::FinishActive,
            "the lane was already finishing",
        ),
        (
            RunningRearmRefusal::WatchdogTripped,
            "a no-progress trip was already standing",
        ),
        (
            RunningRearmRefusal::FrameMissing,
            "the audited pass had nothing left to abandon",
        ),
        (
            RunningRearmRefusal::WrongPhase,
            "only a refusal at the audit or staging step can be continued past",
        ),
        (
            RunningRearmRefusal::ClockUnread,
            "the clock could not be read",
        ),
        (
            RunningRearmRefusal::LaneNotLive,
            "the lane was no longer live",
        ),
        (
            RunningRearmRefusal::CannotResync,
            "the journal stream could not re-sync",
        ),
        (
            RunningRearmRefusal::PublicationPending,
            "the unfinished pass was still standing after the abandon",
        ),
        (
            RunningRearmRefusal::H3SlotHeld,
            "the interrupted work was still held for another part of the capture",
        ),
    ] {
        assert_eq!(
            ClassicDriver::joint_lane_stop_suffix(None, 0, Some(refusal)),
            format!("; the lane could not continue: {clause}"),
            "the gap names {refusal:?}",
        );
    }
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(None, 0, Some(RunningRearmRefusal::BoundSpent),),
        "; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes)",
        "the bound renders the count sentence",
    );
    assert_eq!(
        RunningRearmRefusal::BoundSpent.describe(),
        "the interruption limit was already spent",
        "the bound keeps its standalone clause",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Auditing"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::ClockUnread),
        ),
        " at Auditing; after continuing past 32 interruptions, the lane could not continue: the clock could not be read",
        "an unreadable clock renders its own clause, never the count sentence",
    );
}

#[test]
fn joint_poll_commit_spent_rearm_limit_names_the_limit_in_the_stop() {
    // A stop past the spent re-arm bound says plainly that the
    // limit stopped the lane, through the real driver hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_latched_phase_for_test(Some("Audited"));
    lane.set_scripted_joint_rearms_for_test(crate::inventory_semantics::RUNNING_REARM_LIMIT);
    lane.set_scripted_joint_rearm_refusal_for_test(Some(
        crate::inventory_semantics::RunningRearmRefusal::BoundSpent,
    ));
    driver.seat_mut().install(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable at Audited; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes); broad inventory continues; semantic probes stay attached until exit",
        "the gap names the spent limit as the stop cause"
    );
}

#[test]
fn joint_poll_commit_refused_rearm_names_its_cause_in_the_stop() {
    // The stopped-adapter shape through the real driver hold: the
    // poll refuses, the re-arm is refused (posed: substituted
    // lanes seat no live machine), and the stop gap names the
    // recorded cause instead of a bare phase label.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_latched_phase_for_test(Some("Audited"));
    lane.set_scripted_joint_rearm_refusal_for_test(Some(
        crate::inventory_semantics::RunningRearmRefusal::CannotResync,
    ));
    driver.seat_mut().install(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable at Audited; the lane could not continue: the journal stream could not re-sync; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the refused re-arm's cause"
    );
}

#[test]
fn joint_poll_commit_absent_machine_falls_back_to_legacy() {
    // No live machine (the natural NotInitialized): a Joint-marked
    // lane with nothing to begin on commits the legacy way, like
    // D5's Err path, so the retained pump keeps progress-or-pend.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let lane = joint_lane(WindDownIo::completing(), false);
    driver.seat_mut().install(lane);
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the fallback publishes at once"
    );
    assert_eq!(driver.spies().commit_calls, 1, "one legacy commit runs");
    assert!(!driver.seat().commit_pending(), "the fallback pends nothing");
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "the begin is attempted once"
    );
    assert_eq!(driver.spies().joint_commit_polls, 0, "the fallback never polls");
}

#[test]
fn joint_poll_commit_begin_refusal_holds_lane_and_publishes() {
    // Structural contract (controller ruling E1: the semantic lane
    // must never end the broad inventory): a refused Joint begin
    // (DispositionRequired from any machine latch) holds the lane
    // for exit, discloses it once, commits the pass, and publishes,
    // with no poll. The tick that latched names the stop: the
    // driver keeps the first tick-service refusal instead of
    // dropping it, and the gap carries it. Replaces the old
    // fail-the-call pin, which is superseded by the ruling.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.seat_mut().install(lane);
    // The latch lands on the tick first (production shape: the tick
    // service latches, the next begin refuses); the driver keeps
    // the reason instead of dropping it.
    driver.on_tick();
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused begin publishes the pass past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.seat().commit_pending(),
        "a refused begin pends nothing"
    );
    assert_eq!(driver.spies().joint_commit_polls, 0, "a refused begin never polls");
    assert_eq!(
        driver.spies().commit_calls, 1,
        "the pass commits past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the latched tick refusal"
    );
}

#[test]
fn joint_poll_commit_latched_lane_abandons_for_lane_stop_and_continues() {
    // Production-shape conversion: a latched lane (latched via
    // note_joint_finish_failure, as a machine latch leaves it)
    // whose begin refuses DispositionRequired converts mid-run.
    // The abandon runs (H0 stops) with a lane-stop subject, never
    // "for exit": the run continues. The pass commits and
    // publishes, and later passes continue on the legacy path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::Unavailable);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.seat_mut().install(lane);
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused begin publishes the pass past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.seat().commit_pending(),
        "a refused begin pends nothing"
    );
    assert_eq!(
        driver.spies().commit_calls, 1,
        "the pass commits past the held lane"
    );
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "joint finish abandoned for lane stop")
        .collect();
    assert_eq!(abandons.len(), 1, "the mid-run abandon is disclosed once");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "joint finish abandoned for exit"),
        "a mid-run abandon never says for exit"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    // Later passes continue on the legacy path: no panic, no
    // re-hold, every pass commits its native evidence.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "later passes publish without the lane"
    );
    assert_eq!(driver.spies().commit_calls, 2, "every pass commits");
}

#[test]
fn converted_commit_hold_reports_partial_summary() {
    // A mid-run hold marks the seated summary Partial: the lane
    // stopped with declared loss for the rest of the run, so the
    // report must never read "active" past the hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.seat_mut().install(lane);
    driver.on_tick();
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused begin publishes the pass past the held lane"
    );
    assert_eq!(
        driver.semantic_summary().status,
        crate::inventory_semantics::SemanticCaptureStatus::Partial,
        "a held lane reads partial, never active"
    );
}

#[test]
fn retained_tick_conversion_reports_partial_summary() {
    // Stop-time parity: a Tick-cursor conversion marks the seated
    // summary Partial, exactly like the Poll path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.stop_mut().suspend();
    driver.seat_mut().set_commit_pending(true);
    driver.on_tick();
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert_eq!(
        driver.semantic_summary().status,
        crate::inventory_semantics::SemanticCaptureStatus::Partial,
        "a held lane reads partial, never active"
    );
}

#[test]
fn joint_poll_commit_outstanding_begin_holds_lane_on_poll_refusal() {
    // Structural contract (controller ruling E1: the semantic lane
    // must never end the broad inventory): an outstanding demand
    // without the flag repairs the flag and resumes polling its
    // original ownership, and the resumed poll's refusal holds the
    // lane and publishes instead of failing the call. Replaces the
    // old fail-the-call pin, which is superseded by the ruling.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.seat_mut().install(lane);
    // An outstanding demand without the flag repairs the flag and
    // resumes polling; the resumed poll refuses without a live
    // machine, and the refusal holds the lane.
    let outcome = driver.poll_commit(false);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused resumed poll publishes past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.seat().commit_pending(),
        "the held commit pends nothing"
    );
    assert_eq!(driver.spies().joint_commit_polls, 1, "the call polls once");
    assert_eq!(
        driver.spies().commit_calls, 1,
        "the pass commits past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the poll refusal"
    );
}

#[test]
fn joint_poll_commit_partway_latch_publishes_and_continues() {
    // Partway twin (controller ruling E1): pass 1 publishes
    // healthy, the lane latches mid-run (the tick refuses, then
    // the next begin refuses DispositionRequired), the latched pass
    // still publishes with the named gap, and later passes continue
    // on the legacy path: the run reaches its deadline with every
    // pass's native evidence committed.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    // Pass 1: a Joint lane with no live machine commits the legacy
    // way and publishes, with no stop gap.
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the healthy pass publishes"
    );
    assert_eq!(driver.spies().commit_calls, 1, "the healthy pass commits");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a healthy pass discloses no lane stop"
    );
    // The latch lands mid-run: the tick refuses, then the next
    // pass's begin refuses DispositionRequired.
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated until the latch")
        .set_scripted_joint_begin_for_test(Some(Err(
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
        )));
    driver.on_tick();
    let second = driver.poll_commit(true);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the latched pass still publishes"
    );
    assert!(
        driver.seat().is_empty(),
        "the latched lane is held for exit"
    );
    assert!(!driver.publication_pending(), "nothing pends past the hold");
    assert_eq!(
        driver.spies().commit_calls, 2,
        "the latched pass commits its native evidence"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the latched tick refusal"
    );
    // Pass 3: broad inventory continues without the lane.
    let third = driver.poll_commit(false);
    assert!(
        matches!(
            third,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "later passes publish without the lane"
    );
    assert_eq!(driver.spies().commit_calls, 3, "every pass commits");
}

#[test]
fn retained_tick_commit_refusal_converts_like_poll() {
    // Stop-time twin (Tick sees the refusal first): the deadline
    // lands while a Joint commit is pending, the suspended tick's
    // retained step polls the same commit and it refuses. The
    // outcome must match the Poll path for the same event
    // (controller ruling E1): hold, name the stop, publish past
    // it, no run error — never exit 1 with a bare disposition.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.stop_mut().suspend();
    driver.seat_mut().set_commit_pending(true);
    // The Tick cursor polls the pending commit first and refuses.
    driver.on_tick();
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the commit refusal abandons the unbegun finish"
    );
    assert!(
        !driver.seat().commit_pending(),
        "the held commit pends nothing"
    );
    assert!(
        driver.joint_first_error().get().is_none(),
        "a converted commit refusal keeps no run error"
    );
    // The Poll cursor then commits the legacy way past the held
    // lane and publishes the staged stop gap.
    let polled = driver.poll_commit(false);
    assert!(
        matches!(
            polled,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the pass publishes past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the commit refusal"
    );
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "the retained run folds no error from the conversion"
    );
}

#[test]
fn retained_poll_commit_refusal_converts_before_tick() {
    // Stop-time twin (Poll sees the refusal first): the same
    // deadline-during-pending-commit shape, but the Poll cursor
    // polls before the suspended tick. The outcome must equal the
    // Tick-first twin above: hold, one named stop gap, published
    // pass, no retained error.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.stop_mut().suspend();
    driver.seat_mut().set_commit_pending(true);
    // The Poll cursor polls the pending commit first and refuses.
    let polled = driver.poll_commit(false);
    assert!(
        matches!(
            polled,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.seat().commit_pending(),
        "the held commit pends nothing"
    );
    // The suspended tick past the hold is a no-op.
    driver.on_tick();
    assert!(
        driver.joint_first_error().get().is_none(),
        "a converted commit refusal keeps no run error"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the commit refusal"
    );
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "the retained run folds no error from the conversion"
    );
}

fn stage_observed_s1_edge(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator
        .registry_mut()
        .note_counted_use(None, caller, &key, 336, 100, 200, 0);
    coordinator.registry_mut().publish();
    assert_eq!(
        coordinator.registry().counter_census(),
        (1, 0),
        "the staged edge is observed and unsaturated"
    );
}

#[test]
fn joint_unavailable_fold_degrades_with_observed_s1() {
    // Overload healthy twin: a joint Unavailable finish with S1 data
    // degrades to its counted gaps with rc 0, never rc 1. Calls
    // happened, so the report shows data.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    // The first kept hold carried a typed no-progress overload trip.
    coordinator.set_joint_first_overload(true);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().suspend();
    driver.joint_first_error_mut().pose(crate::inventory_semantics::SemanticRefusal::Unavailable
            .code());
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "an Unavailable finish with observed S1 folds no run error"
    );
    assert!(
        driver.joint_first_error().get().is_none(),
        "the degraded error is consumed, never revived later"
    );
}

/// The lane recorded calls while no probe counter was read yet, or the finish
/// ran out of its time: the report shows the calls and names what is missing,
/// so the run did not fail. Without any call it still does.
#[test]
fn a_held_lane_that_recorded_calls_does_not_fail_the_run() {
    let unavailable = crate::inventory_semantics::SemanticRefusal::Unavailable.code();
    for error in [unavailable, SETTLE_BOUND_REACHED] {
        for saw_calls in [true, false] {
            let mut coordinator = coordinator();
            let mut held = FirstJointError::default();
            held.keep(
                &mut coordinator,
                HeldJointError {
                    error: error.to_string(),
                    overload: true,
                    saw_calls,
                },
            );
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coordinator, headless.display);
            driver.stop_mut().request();
            driver.seat_mut().set_finish(JointFinishDriver::Abandoned);
            *driver.joint_first_error_mut() = held;
            let failed = driver.fold_retained_joint_error(None);
            assert_eq!(
                failed.map(|error| error.to_string()).as_deref(),
                (!saw_calls).then_some(error),
                "{error}, calls recorded: {saw_calls}"
            );
        }
    }
}

#[test]
fn joint_unavailable_fold_refuses_without_observed_s1() {
    // Failure twin: the same Unavailable finish with no observed S1
    // edge keeps today's refusal, so an empty run still ends rc 1.
    let mut coordinator = coordinator();
    assert_eq!(
        coordinator.registry().counter_census(),
        (0, 0),
        "the twin stages no observed edge"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().suspend();
    driver.joint_first_error_mut().pose(crate::inventory_semantics::SemanticRefusal::Unavailable
            .code());
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("semantic_unavailable"),
        "an Unavailable finish with no S1 data still ends the run"
    );
    assert!(
        driver.joint_first_error().get().is_none(),
        "the folded error is consumed"
    );
}

#[test]
fn joint_internal_unavailable_fold_still_fails_with_observed_s1() {
    // No false green: the same Unavailable code with S1 data but no
    // typed overload trip (an internal invariant refusal) still ends
    // the run rc 1; observed data elsewhere never excuses it.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    assert!(!coordinator.joint_first_overload());
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().suspend();
    driver.joint_first_error_mut().pose(crate::inventory_semantics::SemanticRefusal::Unavailable
            .code());
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("semantic_unavailable"),
        "an internal Unavailable ends the run even with S1 data"
    );
}

#[test]
fn joint_other_fold_still_fails_with_observed_s1() {
    // Only the exact Unavailable code degrades: any other joint
    // finish error still ends the run even with S1 data.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().suspend();
    driver.joint_first_error_mut().pose("joint finish disposition required");
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("joint finish disposition required"),
        "a non-Unavailable finish still ends the run with S1 data"
    );
}

#[test]
fn joint_unavailable_fold_degrades_on_stop_requested_abandoned() {
    // Stop-requested twin of the overload degradation: the same
    // Unavailable finish with S1 data folds no error through the
    // stop-requested plus abandoned arm either.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    // The first kept hold carried a typed no-progress overload trip.
    coordinator.set_joint_first_overload(true);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().request();
    driver.seat_mut().set_finish(JointFinishDriver::Abandoned);
    driver.joint_first_error_mut().pose(crate::inventory_semantics::SemanticRefusal::Unavailable
            .code());
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "the stop-requested arm degrades with observed S1 too"
    );
}

#[test]
fn joint_unavailable_fold_refuses_on_stop_requested_abandoned_without_s1() {
    // Stop-requested failure twin: no S1 data, so the Unavailable
    // finish still ends the run through that arm.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().request();
    driver.seat_mut().set_finish(JointFinishDriver::Abandoned);
    driver.joint_first_error_mut().pose(crate::inventory_semantics::SemanticRefusal::Unavailable
            .code());
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("semantic_unavailable"),
        "the stop-requested arm keeps the refusal without S1 data"
    );
}

#[test]
fn retained_deadline_with_pending_publication_names_the_retained_run() {
    // When the deadline retains the run while a Joint publication
    // pends, the consumer names the retained drain on stderr, so a
    // slow drain is visible instead of a silent hang. The
    // conversion still finalizes the run without an error.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.seat_mut().set_commit_pending(true);
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::Deadline, None);
    assert!(outcome.retained.is_some(), "the deadline retains the run");
    assert!(driver.stop().suspended(), "the run suspends beside the driver");
    super::take_warned_for_test();
    let stop_now = || false;
    let clock = consume_clock(&stop_now);
    let (stopped, error, _zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        stopped.is_some() || error.is_none(),
        "the retained run finalizes"
    );
    assert!(error.is_none(), "the conversion folds no run error");
    let warned = super::take_warned_for_test();
    assert!(
        warned.iter().any(|line| line.contains("deadline")
            && line.contains("joint publication")
            && line.contains("retained run")),
        "the retained drain is named on stderr: {warned:?}"
    );
}

#[test]
fn retained_operator_stop_freezes_prearm_probe_and_stop() {
    // A scan-only retained run with a pending Joint publication and an
    // operator stop freezes the pre-arm probe and stop instant on entry
    // to the retained drain. Without the freeze, the probe stays None
    // and the terminal watch ends `scope_end` with `until` omitted;
    // with it, the watch ends `stop` with a bound.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "retained-stop"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let stop = || true;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().set_probe(Some(&stop));
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.seat_mut().set_commit_pending(true);
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::OperatorStop, None);
    assert!(outcome.retained.is_some(), "the stop retains the run");
    let stop_now = || false;
    let clock = consume_clock(&stop_now);
    let (stopped, error, _zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(error.is_none(), "the retained run finalizes");
    assert_eq!(driver.stop().frozen(), Some(true));
    assert!(stopped.is_none(), "a scan lane stops nothing");
    assert!(driver.coordinator().has_prearm());
    let stop = driver.stop().frozen().unwrap_or(false) || driver.coordinator().capture_failed();
    let cause = if stop {
        crate::render::PrearmWatchEnd::Stop
    } else {
        crate::render::PrearmWatchEnd::ScopeEnd
    };
    driver.coordinator_mut().finish_prearm_watches(cause, None);
    let watch = *driver.coordinator().prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.ended_by, Some(crate::render::PrearmWatchEnd::Stop));
    assert!(
        watch.until_ns.is_some(),
        "the frozen stop bounds the watch: {watch:?}"
    );
}
