
/// E5 guard: a finish no-progress trip still refuses re-arm — the
/// latch stands for the hold with the trip named, the publication is
/// left for the hold's own abandon, and no re-arm gap lands.
fn watchdog_entry_finish_trip_refusal() {
    const ROW: &str = "E5 finish-trip refusal";
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.refuse_at_audited(2);
    fixture.machine.pose_finish_no_progress_trip_for_test();
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "{ROW}: the finish trip keeps the latch"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::WatchdogTripped),
        "{ROW}: the stop names the standing finish trip"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "{ROW}: the latch stands for the hold"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "{ROW}: the publication is left for the hold's own abandon"
    );
    assert!(
        !fixture
            .all_gap_subjects()
            .iter()
            .any(|seen| seen == QUANTUM_ABANDONED),
        "{ROW}: no re-arm gap lands"
    );
}

/// E9a: a delivery-stuck consumer parks instead of tripping the
/// lane — a BoundNotReady seal failure pins the cursor
/// (spend-then-refund, net zero); the watchdog parks the stuck
/// consumer (forced-fallback degrade with counted loss plus a named
/// park gap) and the frame completes with no trip, no abandon and no
/// rearm. The posed failure stands in for any production Retry-pin
/// (BoundNotReady, H3Pending or FrontierRegression at delivery).
fn watchdog_entry_consumer_park_no_trip() {
    const ROW: &str = "E9a consumer park, no trip";
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    watchdog_drive_to_applied(&mut fixture);
    let target = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
        .next()
        .expect("one stuck target")
        .0;
    let failure = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .scripted_failure(
            JournalGap::BoundNotReady,
            target.bootstrap(),
            crate::semantics_objects::ObjectEffects::default(),
        );
    fixture.machine.pose_frame_failure_for_test(failure);
    // Backdate the stall clock WITHOUT freezing the polls: seals and
    // deliveries run naturally against the stuck failure.
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    fixture
        .machine
        .set_finish_no_progress_since_for_test(Some(std::time::Instant::now() - (bound + margin)));
    let mut published = false;
    for _ in 0..64 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(JointServiceProgress::Pending) => {}
            Err(_) => break,
        }
    }
    assert!(
        published,
        "{ROW}: the frame completes past its parked consumer"
    );
    assert_eq!(
        fixture.machine.audit_no_progress_trip_for_test(),
        None,
        "{ROW}: no trip stands"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        0,
        "{ROW}: no rearm consumed"
    );
    assert!(
        watchdog_rearm_gap_reasons(&fixture).is_empty(),
        "{ROW}: no abandon gap lands"
    );
    let feed = watchdog_feed_states(&fixture, 0);
    assert_eq!(feed.len(), 1, "{ROW}: one stuck incarnation");
    assert_eq!(
        feed[0].1.1, 0,
        "{ROW}: the parked feed stages nothing after"
    );
    assert_ne!(
        feed[0].1.0,
        FeedMode::Joint,
        "{ROW}: the parked feed leaves Joint"
    );
    assert!(
        watchdog_scope_gaps(&fixture)
            .iter()
            .any(|(subject, _)| subject == "joint stuck consumer parked"),
        "{ROW}: the park stages its named gap"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let mut park_callers = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "joint stuck consumer parked")
        .map(|gap| gap.caller)
        .collect::<Vec<_>>();
    park_callers.extend(
        registry
            .staged_gaps_for_test()
            .into_iter()
            .filter(|gap| gap.subject == "joint stuck consumer parked")
            .map(|gap| gap.caller),
    );
    assert_eq!(
        park_callers,
        [Some(target.caller())],
        "{ROW}: the park gap names exactly its stuck caller"
    );
}

/// The parked-consumer gap counts every head the forced fallback
/// degraded across its delivery slices, not just the terminal slice's
/// single head: three queued calls replay over three slices, so the
/// public gap ends with `(3 calls)`.
#[test]
fn watchdog_park_gap_counts_every_replayed_head() {
    const ROW: &str = "park gap exact count";
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    watchdog_drive_to_applied(&mut fixture);
    let target = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
        .next()
        .expect("one stuck target")
        .0;
    let failure = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .scripted_failure(
            crate::semantics_objects::journal::JournalGap::BoundNotReady,
            target.bootstrap(),
            crate::semantics_objects::ObjectEffects::default(),
        );
    fixture.machine.pose_frame_failure_for_test(failure);
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    fixture
        .machine
        .set_finish_no_progress_since_for_test(Some(std::time::Instant::now() - (bound + margin)));
    let mut published = false;
    for _ in 0..64 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(JointServiceProgress::Pending) => {}
            Err(_) => break,
        }
    }
    assert!(
        published,
        "{ROW}: the frame completes past its parked consumer"
    );
    let feed = watchdog_feed_states(&fixture, 0);
    assert_eq!(feed.len(), 1, "{ROW}: one stuck incarnation");
    assert_eq!(
        feed[0].1.1, 0,
        "{ROW}: the parked feed stages nothing after"
    );
    assert_eq!(
        feed[0].1.3, 3,
        "{ROW}: all three queued calls replay through the forced fallback"
    );
    assert_eq!(
        feed[0].1.6, 0,
        "{ROW}: the forced fallback disposes nothing as loss"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let mut reasons: Vec<String> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "joint stuck consumer parked")
        .map(|gap| gap.reason.clone())
        .collect();
    reasons.extend(
        registry
            .staged_gaps_for_test()
            .into_iter()
            .filter(|gap| gap.subject == "joint stuck consumer parked")
            .map(|gap| gap.reason),
    );
    assert_eq!(reasons.len(), 1, "{ROW}: one park gap lands: {reasons:?}");
    assert!(
        reasons[0].ends_with("(3 calls)"),
        "{ROW}: the park gap counts all three replayed heads, got {:?}",
        reasons[0]
    );
}

/// Parking runs bounded and resumes: an empty budget yields with
/// the park cursor persisting, and the next call parks the streaked
/// consumer and completes. The parked consumer then degrades with
/// its named gap and the frame completes.
#[test]
fn watchdog_park_runs_bounded_and_resumes() {
    const ROW: &str = "park bounded resume";
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::joint_audit::ParkProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    watchdog_drive_to_applied(&mut fixture);
    let target = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
        .next()
        .expect("one stuck target")
        .0;
    let failure = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .scripted_failure(
            crate::semantics_objects::journal::JournalGap::BoundNotReady,
            target.bootstrap(),
            crate::semantics_objects::ObjectEffects::default(),
        );
    fixture.machine.pose_frame_failure_for_test(failure);
    match fixture.service(1) {
        Ok(JointServiceProgress::Pending) => {}
        other => panic!("{ROW}: the retry pends, got {other:?}"),
    }
    let states = fixture.machine.frame_consumer_states_for_test();
    assert_eq!(states.len(), 1, "{ROW}: one consumer");
    assert_eq!(states[0].1, "Pending", "{ROW}: the consumer pends");
    assert!(states[0].2 > 0, "{ROW}: the retry streaks");
    let mut empty = 0usize;
    assert_eq!(
        fixture.machine.park_for_test(&mut empty),
        ParkProgress::Yielded,
        "{ROW}: an empty budget yields the park"
    );
    let mut budget = 10usize;
    assert_eq!(
        fixture.machine.park_for_test(&mut budget),
        ParkProgress::Done(1),
        "{ROW}: the resumed park parks the streaked consumer"
    );
    let states = fixture.machine.frame_consumer_states_for_test();
    assert!(states[0].3, "{ROW}: the consumer parks");
    let mut published = false;
    for _ in 0..64 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(JointServiceProgress::Pending) => {}
            Err(_) => break,
        }
    }
    assert!(
        published,
        "{ROW}: the frame completes past its parked consumer"
    );
    assert!(
        watchdog_scope_gaps(&fixture)
            .iter()
            .any(|(subject, _)| subject == "joint stuck consumer parked"),
        "{ROW}: the park stages its named gap"
    );
}

/// A barrier-free scan that consumes exactly its reserve still leaves
/// the park a turn: 64 capacity-refused BEGINs on the attested image
/// clear with zero units left, so the first watchdog tick parks
/// nothing; the retained clear hands the next tick's reserve to the
/// park instead of rescanning, and the frame completes past it.
#[test]
fn watchdog_barrier_clear_reserve_parks_next_tick() {
    const ROW: &str = "barrier clear keeps a park turn";
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    // BEGIN-only in-flight calls: no terminals finish them, so the
    // refused staging survives to the watchdog scan.
    for (index, sequence) in (2..66u64).enumerate() {
        let name = ["C_SignInit", "C_SignUpdate", "C_SignFinal"][index % 3];
        let (begin, _) = fixture.scene.encoded(pid, 0, name, sequence);
        fixture.scene.drain.source_mut().push_record(begin.to_vec());
    }
    assert!(
        fixture.machine.begin_commit(true).is_ok(),
        "{ROW}: the lane accepts the refused calls' commit"
    );
    for _ in 0..512 {
        if fixture.machine.diagnostic_snapshot_for_test().0 == "Ingesting" {
            break;
        }
        fixture.service(1).unwrap_or_else(|reason| {
            panic!("{ROW}: the refused quantum must reach ingest: {reason:?}")
        });
    }
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Ingesting",
        "{ROW}: the quantum waits at ingest"
    );
    // Freeze ledger charges for the ingest step only: the 64 BEGINs
    // refuse on capacity through the real ingest path. Grants bind
    // unfrozen above; H9 stages at commit time below.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .ledger_mut()
        .set_byte_limit(0);
    for _ in 0..512 {
        let label = fixture.machine.diagnostic_snapshot_for_test().0;
        if label != "Ingesting" {
            break;
        }
        fixture.service(1).unwrap_or_else(|reason| {
            panic!("{ROW}: the refused quantum must ingest past its refusal: {reason:?}")
        });
    }
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .ledger_mut()
        .set_byte_limit(crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT as u64);
    fixture.reach_phase("Audited");
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .has_seal_barrier(),
        "{ROW}: attested staging bars nothing (control)"
    );
    let mut probe = 64usize;
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .has_seal_barrier_bounded(&mut probe),
        crate::semantics_objects::journal::BarrierCheck::Clear,
        "{ROW}: precondition: the scan clears"
    );
    assert_eq!(
        probe, 0,
        "{ROW}: precondition: the clear consumes exactly its reserve"
    );
    let target = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
        .next()
        .expect("one stuck target")
        .0;
    let failure = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .scripted_failure(
            JournalGap::BoundNotReady,
            target.bootstrap(),
            crate::semantics_objects::ObjectEffects::default(),
        );
    fixture.machine.pose_frame_failure_for_test(failure);
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    fixture
        .machine
        .set_finish_no_progress_since_for_test(Some(std::time::Instant::now() - (bound + margin)));
    let mut published = false;
    for _ in 0..64 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(JointServiceProgress::Pending) => {}
            Err(_) => break,
        }
    }
    assert!(
        published,
        "{ROW}: the frame completes past its parked consumer"
    );
    assert_eq!(
        fixture.machine.audit_no_progress_trip_for_test(),
        None,
        "{ROW}: no trip stands"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        0,
        "{ROW}: no rearm consumed"
    );
    assert!(
        watchdog_scope_gaps(&fixture)
            .iter()
            .any(|(subject, _)| subject == "joint stuck consumer parked"),
        "{ROW}: the park stages its named gap"
    );
}

/// An Idle tick that spends its budget on scoped recovery must not
/// collect on the stale pre-recovery allowance: with exactly the
/// entry cost in budget, the tick completes the void, then collects
/// at most the honest remainder (the unspent empty-completion unit,
/// if any) instead of the whole pre-recovery allowance.
#[test]
fn idle_recovery_yields_collection_when_budget_spent() {
    const ROW: &str = "recovery spends before collection";
    use crate::inventory_semantics::{JointServiceProgress, JointWorkBudget};
    fn stuck_idle_scene() -> MachineScene {
        let mut scene = MachineScene::new(1);
        scene.prime(1);
        let pid = std::process::id();
        scene.scene.push(pid, 0, "C_SignInit", 2);
        scene.scene.push(pid, 0, "C_SignUpdate", 3);
        scene.scene.push(pid, 0, "C_SignFinal", 4);
        watchdog_drive_to_applied(&mut scene);
        scene.native.fail_native_once = Some(SemanticRefusal::Unavailable);
        assert_eq!(
            scene.service(1),
            Err(SemanticRefusal::Unavailable),
            "the transient refusal latches"
        );
        assert_eq!(
            scene.rearm("semantic_unavailable"),
            Some(true),
            "the refused quantum re-arms"
        );
        scene
    }
    // Measure the exact Idle-entry cost on twin scenes in two
    // components. The absence scan runs first on a break-pending
    // scene through one-unit services: each service that leaves the
    // break pending spent exactly its unit on one scan step (a
    // service cannot split one unit across the scan and recovery),
    // and the scan attests nothing (keys_total is unchanged), so
    // the recovery basis is identical everywhere. The recovery
    // itself is measured through direct bounded calls on a second
    // scene, where no collection can pollute the count.
    let mut absence = stuck_idle_scene();
    // The absence scan runs with the same drain contents as the
    // measured tick below: stage identical bait first.
    let bait_pid = std::process::id();
    for (index, sequence) in (100..110u64).enumerate() {
        let name = ["C_SignInit", "C_SignUpdate", "C_SignFinal"][index % 3];
        absence.scene.push(bait_pid, 0, name, sequence);
    }
    let keys_before = absence
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis()
        .keys_total;
    let mut cost_absence = 0usize;
    for _ in 0..512 {
        let mut budget = JointWorkBudget {
            remaining_actions: 1,
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
        };
        absence
            .service_with_budget(&mut budget)
            .unwrap_or_else(|reason| {
                panic!("{ROW}: the measuring services never refuse: {reason:?}")
            });
        if !absence
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .scoped_break_pending()
        {
            break;
        }
        assert_eq!(
            absence.machine.diagnostic_snapshot_for_test().0,
            "Idle",
            "{ROW}: precondition: absence services stay Idle"
        );
        assert_eq!(
            budget.remaining_actions, 0,
            "{ROW}: precondition: each absence service spends its unit"
        );
        cost_absence += 1;
    }
    assert!(
        !absence
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .scoped_break_pending(),
        "{ROW}: precondition: the absence scan terminates"
    );
    assert_eq!(
        absence
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .joint_void_diagnosis()
            .keys_total,
        keys_before,
        "{ROW}: precondition: the absence scan attests nothing"
    );
    let mut recovery = stuck_idle_scene();
    let mut calls_rec = 0usize;
    let mut cost_rec = 0usize;
    for _ in 0..512 {
        let mut allowance = 1usize;
        let progress = recovery
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .void_ingest_break_bounded(&mut allowance)
            .unwrap_or_else(|reason| panic!("{ROW}: the measured void never refuses: {reason:?}"));
        calls_rec += 1;
        cost_rec += 1 - allowance;
        if matches!(
            progress,
            crate::semantics_objects::journal::joint_driver::RecoveryProgress::Done(_)
        ) {
            break;
        }
    }
    assert!(
        !recovery
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .scoped_break_pending(),
        "{ROW}: precondition: the measured break is consumed"
    );
    // Empty completion slices spend nothing but still need a live
    // budget to run, so the single service below is budgeted by
    // call count, not by spend. At most the final call spends
    // nothing; its unit is the honest remainder collection may
    // still use.
    let phantom = calls_rec - cost_rec;
    assert!(phantom <= 1, "{ROW}: precondition: at most one empty call");
    let cost = calls_rec + cost_absence;
    assert!(cost > 0, "{ROW}: precondition: the recovery spends");
    let mut fixture = stuck_idle_scene();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .scoped_break_pending(),
        "{ROW}: precondition: the scoped break pends"
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Idle",
        "{ROW}: precondition: the lane idles after re-arm"
    );
    let pid = std::process::id();
    for (index, sequence) in (100..110u64).enumerate() {
        let name = ["C_SignInit", "C_SignUpdate", "C_SignFinal"][index % 3];
        fixture.scene.push(pid, 0, name, sequence);
    }
    let waiting = fixture.scene.drain.source().remaining();
    assert!(waiting > 0, "{ROW}: precondition: bait waits in the drain");
    let mut budget = JointWorkBudget {
        remaining_actions: cost,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
    };
    let outcome = fixture.service_with_budget(&mut budget);
    assert_eq!(
        outcome,
        Ok(JointServiceProgress::Pending),
        "{ROW}: the spent tick yields"
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .scoped_break_pending(),
        "{ROW}: the recovery consumed its break"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .scoped_recovery_progress_for_test(),
        None,
        "{ROW}: the recovery completed within the budget"
    );
    assert_eq!(
        fixture.scene.drain.source().remaining(),
        waiting - phantom,
        "{ROW}: collection uses exactly the honest remainder"
    );
    if phantom == 0 {
        assert_eq!(
            fixture.machine.diagnostic_snapshot_for_test().0,
            "Idle",
            "{ROW}: no collection starts on a spent tick"
        );
    }
}
