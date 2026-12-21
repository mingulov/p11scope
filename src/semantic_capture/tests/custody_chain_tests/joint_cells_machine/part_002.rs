joint_cell!(
    joint_cell_j4_capture_error,
    CellState::J4,
    CellEvent::CaptureError,
    capture_error_body
);
joint_cell!(
    joint_cell_j4_sink_failure,
    CellState::J4,
    CellEvent::SinkFailure,
    sink_failure_body
);
joint_cell!(
    joint_cell_j5_stop,
    CellState::J5,
    CellEvent::Stop,
    stop_body
);
joint_cell!(
    joint_cell_j5_deadline,
    CellState::J5,
    CellEvent::Deadline,
    deadline_body
);
joint_cell!(
    joint_cell_j5_capture_error,
    CellState::J5,
    CellEvent::CaptureError,
    capture_error_body
);
joint_cell!(
    joint_cell_j5_sink_failure,
    CellState::J5,
    CellEvent::SinkFailure,
    sink_failure_body
);
joint_cell!(
    joint_cell_j6_stop,
    CellState::J6,
    CellEvent::Stop,
    stop_body
);
joint_cell!(
    joint_cell_j6_deadline,
    CellState::J6,
    CellEvent::Deadline,
    deadline_body
);
joint_cell!(
    joint_cell_j6_capture_error,
    CellState::J6,
    CellEvent::CaptureError,
    capture_error_body
);
joint_cell!(
    joint_cell_j6_sink_failure,
    CellState::J6,
    CellEvent::SinkFailure,
    sink_failure_body
);
joint_cell!(
    joint_cell_j7_stop,
    CellState::J7,
    CellEvent::Stop,
    stop_body
);
joint_cell!(
    joint_cell_j7_deadline,
    CellState::J7,
    CellEvent::Deadline,
    deadline_body
);
joint_cell!(
    joint_cell_j7_capture_error,
    CellState::J7,
    CellEvent::CaptureError,
    capture_error_body
);
joint_cell!(
    joint_cell_j7_sink_failure,
    CellState::J7,
    CellEvent::SinkFailure,
    sink_failure_body
);
joint_cell!(
    joint_cell_j8_stop,
    CellState::J8,
    CellEvent::Stop,
    stop_body
);
joint_cell!(
    joint_cell_j8_deadline,
    CellState::J8,
    CellEvent::Deadline,
    deadline_body
);
joint_cell!(
    joint_cell_j8_capture_error,
    CellState::J8,
    CellEvent::CaptureError,
    capture_error_body
);
joint_cell!(
    joint_cell_j8_sink_failure,
    CellState::J8,
    CellEvent::SinkFailure,
    sink_failure_body
);
joint_cell!(
    joint_cell_j10_stop,
    CellState::J10,
    CellEvent::Stop,
    j10_stop_body
);
joint_cell!(
    joint_cell_j10_deadline,
    CellState::J10,
    CellEvent::Deadline,
    j10_deadline_body
);
joint_cell!(
    joint_cell_j10_capture_error,
    CellState::J10,
    CellEvent::CaptureError,
    j10_error_body
);
joint_cell!(
    joint_cell_j10_sink_failure,
    CellState::J10,
    CellEvent::SinkFailure,
    j10_error_body
);

/// Control: the R16 shape WITH journal rows present stages and
/// publishes. Two providers, many modeled calls in one quantum, every
/// birth refused (the marker is unwired, so no Joint feed exists), zero
/// Joint feeds. The H8-absent twin below is the live case.
#[test]
fn joint_machine_h8_present_s1only_batch_publishes() {
    let mut scene = MachineScene::new(2);
    scene.native.fail_births = true;
    let pid = std::process::id();
    let mut seq = 1u64;
    for _ in 0..2 {
        for file in [0u32, 1] {
            for name in [
                "C_CreateObject",
                "C_SignInit",
                "C_SignUpdate",
                "C_SignFinal",
            ] {
                scene.scene.push(pid, file, name, seq);
                seq += 1;
            }
        }
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("h8-present-s1only", None);
    assert_eq!(
        scene.machine.staging_detail_for_test(),
        None,
        "successful Staging retains no refusal"
    );
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "a grant exists: the machine took the ingest path, like live"
    );
    assert!(
        !scene.native.birth_outcomes.is_empty()
            && scene
                .native
                .birth_outcomes
                .iter()
                .all(|(_, result)| result.is_err()),
        "every birth refused, like live: {:?}",
        scene.native.birth_outcomes
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "zero Joint feeds, like live"
    );
    let api: u64 = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|record| record.api_returns)
        .sum();
    assert_eq!(api, 16, "all sixteen S1-only calls stage their S1 facts");
    let mut staged = 0u64;
    for record in scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
    {
        staged += 1;
        // Two observed `C_SignInit` calls start two operations and the
        // two `C_SignFinal` calls complete them; nothing is orphaned.
        // Exact counts: an invented start or completion would fail
        // here.
        assert_eq!(
            record.semantics.as_ref().map(|edge| edge.started()),
            Some(2),
            "the staged edge starts exactly its two observed calls"
        );
        assert_eq!(
            record.semantics.as_ref().map(|edge| edge.completed()),
            Some(2),
            "the staged edge completes exactly its two observed calls"
        );
        assert_eq!(
            record.semantics.as_ref().map(|edge| edge.orphans()),
            Some(0),
            "the staged edge stages no orphans"
        );
    }
    assert_eq!(staged, 2, "the batch stages one edge per file");
}

/// The live R16 case: ordinary EVENTS rows with NO journal rows (the
/// object-journal BPF is compiled into no flavor, so live emits one
/// CALL row per call and opens no H8 entry). Every birth refused, zero
/// Joint feeds. The transaction must still publish its S1 facts.
#[test]
fn joint_machine_h8_absent_s1only_batch_publishes() {
    use p11scope_ebpf_common::object_journal::JournalRecord;
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let pid = std::process::id();
    let descriptors = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    for seq in 1..=8u64 {
        let (_, end) = scene.scene.encoded(pid, 0, "C_SignInit", seq);
        let payload =
            match p11scope_ebpf_common::object_journal::decode_journal_record(&end, &descriptors) {
                Some(JournalRecord::End(end)) => end.payload_base(),
                other => panic!("the shaped END decodes: {other:?}"),
            };
        // The bare CALL row only: no journal BEGIN/END enters the drain,
        // so ingest opens no H8 entry for these admissions.
        scene
            .scene
            .drain
            .source_mut()
            .push_record(crate::events::record_bytes(&payload));
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("h8-absent-s1only", None);
    assert_eq!(
        scene.machine.staging_detail_for_test(),
        None,
        "successful Staging retains no refusal"
    );
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "a grant exists: the machine took the ingest path, like live"
    );
    assert!(
        !scene.native.birth_outcomes.is_empty()
            && scene
                .native
                .birth_outcomes
                .iter()
                .all(|(_, result)| result.is_err()),
        "every birth refused, like live: {:?}",
        scene.native.birth_outcomes
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "zero Joint feeds, like live"
    );
    let api: u64 = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|record| record.api_returns)
        .sum();
    assert_eq!(api, 8, "all eight S1-only calls stage their S1 facts");
    let mut staged = 0u64;
    for record in scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
    {
        staged += 1;
        // Eight observed `C_SignInit` calls start eight operations;
        // nothing finalizes, so nothing completes and nothing is
        // orphaned. Exact counts: an invented start or completion
        // would fail here.
        assert_eq!(
            record.semantics.as_ref().map(|edge| edge.started()),
            Some(8),
            "the staged edge starts exactly the eight observed calls"
        );
        assert_eq!(
            record.semantics.as_ref().map(|edge| edge.completed()),
            Some(0),
            "the staged edge completes nothing without a final call"
        );
        assert_eq!(
            record.semantics.as_ref().map(|edge| edge.orphans()),
            Some(0),
            "the staged edge stages no orphans"
        );
    }
    assert_eq!(staged, 1, "the batch stages one edge");
}

/// Staging names its refusal: with journal rows present but the H8
/// adapter stopped, the per-admission step refuses and the machine
/// retains the exact sub-exit for the drive line.
#[test]
fn joint_machine_staging_refusal_names_its_sub_exit() {
    use crate::inventory_semantics::{SemanticRefusal, StagingDetail};
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let pid = std::process::id();
    for seq in 1..=2u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    assert_eq!(
        scene.machine.staging_detail_for_test(),
        None,
        "no diagnosis before the refusal"
    );
    {
        let (adapter, model) = scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .parts();
        let _ = adapter.stop(model);
    }
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable
    );
    assert_eq!(phase_of(&scene), "Staging");
    let (_, stage, _, _) = scene
        .scene
        .real
        .scene
        .coordinator
        .prepared_staging_progress(&scene.scene.real.lane)
        .expect("the refused batch is still prepared");
    let detail = scene
        .machine
        .staging_detail_for_test()
        .expect("the Staging refusal is retained");
    assert_eq!(
        detail,
        StagingDetail::StageNext {
            reason: crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::Admission,
            stage,
        }
    );
    assert_eq!(detail.to_string(), format!("stage_next:Admission@{stage}"));
}

/// Staging names an incomplete batch: when the staging cursor finds the
/// claim scan short of the batch end, the completion check refuses
/// `Unavailable` and the machine retains the `Finish` cursor state
/// (the abandon producer the Running re-arm then discards). Healthy
/// twin: the same batch with its scan complete stages, completes and
/// leaves Staging with no detail.
#[test]
fn joint_machine_staging_finish_refusal_names_its_cursors() {
    use crate::inventory_semantics::{SemanticRefusal, StagingDetail};
    for incomplete in [false, true] {
        let mut scene = MachineScene::new(1);
        let pid = std::process::id();
        for seq in 1..=2u64 {
            scene.scene.push(pid, 0, "C_SignInit", seq);
        }
        scene.machine.begin_commit(true).unwrap();
        scene.reach_phase("Staging");
        if incomplete {
            scene
                .scene
                .real
                .scene
                .coordinator
                .pose_incomplete_claim_scan_for_test();
        }
        let result = scene.service(1024);
        let detail = scene.machine.staging_detail_for_test();
        if incomplete {
            assert_eq!(result.unwrap_err(), SemanticRefusal::Unavailable);
            assert_eq!(phase_of(&scene), "Staging");
            assert!(
                matches!(
                    detail,
                    Some(StagingDetail::Finish { claim, len, domain: true, .. }) if claim + 1 == len
                ),
                "the Finish refusal names the short claim scan: {detail:?}"
            );
        } else {
            assert!(result.is_ok(), "the complete batch stages: {result:?}");
            assert_ne!(phase_of(&scene), "Staging");
            assert_eq!(detail, None, "no refusal, no detail");
        }
    }
}

/// Witness shape (tip-loaded-5): staging refusals, an abandoned quantum
/// via the running re-arm, then a terminal staging latch with no watchdog
/// trip. The terminal latch types `Staging`: an overload with observed
/// calls degrades to counted gaps with rc=0. The first abandoned quantum
/// here is a staging `Finish` refusal (the witness's was `StageNext`);
/// the typed terminal state is identical: a `StageNext:Admission` latch,
/// an abandoned quantum behind it, `Unavailable`, and no trip.
#[test]
fn joint_overload_cause_types_staging_refusal_after_rearm() {
    use crate::inventory_semantics::{JointOverloadCause, SemanticRefusal};
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let pid = std::process::id();
    for seq in 1..=2u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    scene
        .scene
        .real
        .scene
        .coordinator
        .pose_incomplete_claim_scan_for_test();
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable,
        "the incomplete batch latches Staging first"
    );
    assert_eq!(phase_of(&scene), "Staging");
    assert!(
        scene.rearm("semantic_unavailable").is_some(),
        "the staging latch re-arms past its abandoned quantum"
    );
    assert_eq!(
        scene.machine.running_rearms_for_test(),
        1,
        "one quantum abandoned, like the witness"
    );
    assert!(
        scene
            .all_gap_subjects()
            .iter()
            .any(|seen| seen == QUANTUM_ABANDONED),
        "the abandoned quantum is a counted gap"
    );
    for seq in 3..=4u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    {
        let (adapter, model) = scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .parts();
        let _ = adapter.stop(model);
    }
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable,
        "staging refuses the terminal latch"
    );
    assert_eq!(phase_of(&scene), "Staging");
    assert_eq!(
        scene
            .machine
            .staging_detail_for_test()
            .map(|detail| detail.to_string()),
        Some("stage_next:Admission@0".to_string()),
        "the terminal latch is the witness's staging refusal"
    );
    assert_eq!(
        scene.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(scene.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(scene.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(
        scene.machine.overload_cause(),
        Some(JointOverloadCause::Staging),
        "a staging latch with no trip still types its overload cause"
    );
}

/// No false green: the `Finish` sub-exit latches `Unavailable` with
/// its cursor detail, but an incomplete batch is a cursor invariant,
/// never overload, so the terminal cause stays empty (rc=1) even with
/// observed calls. Twin of the `StageNext:Admission` positive above.
#[test]
fn joint_overload_cause_ignores_staging_finish_refusal() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut scene = MachineScene::new(1);
    let pid = std::process::id();
    for seq in 1..=2u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    scene
        .scene
        .real
        .scene
        .coordinator
        .pose_incomplete_claim_scan_for_test();
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable
    );
    assert_eq!(phase_of(&scene), "Staging");
    assert!(
        scene.machine.staging_detail_for_test().is_some(),
        "the Finish refusal retains its cursor detail"
    );
    assert_eq!(
        scene.machine.overload_cause(),
        None,
        "a Finish invariant latch never types as overload"
    );
}

/// No false green: a `StageNext` ownership refusal latches `Unavailable`
/// with its typed reason, but foreign ownership is an invariant, never
/// overload, so the terminal cause stays empty (rc=1). Twin of the
/// `StageNext:Admission` positive above.
#[test]
fn joint_overload_cause_ignores_staging_foreign_capture() {
    use crate::inventory_semantics::SemanticRefusal;
    use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
    let mut scene = MachineScene::new(1);
    let pid = std::process::id();
    for seq in 1..=2u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    scene
        .scene
        .real
        .scene
        .coordinator
        .pose_prepared_batch_domain_for_test(crate::attach::capture::NativeDomainId::mint());
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable
    );
    assert_eq!(phase_of(&scene), "Staging");
    assert!(
        matches!(
            scene.machine.staging_detail_for_test(),
            Some(crate::inventory_semantics::StagingDetail::StageNext {
                reason: RawQuantumRefusal::ForeignCapture,
                ..
            })
        ),
        "the latch retains its typed ownership refusal"
    );
    assert_eq!(
        scene.machine.overload_cause(),
        None,
        "a foreign-ownership latch never types as overload"
    );
}

/// The re-arm arm, Audited side: a refused Audited frame latches with no
/// trip, in the transient shape the running re-arm admits, so the cause
/// is `Rearm`.
#[test]
fn joint_overload_cause_types_audited_frame_refusal() {
    use crate::inventory_semantics::{JointOverloadCause, SemanticRefusal};
    let mut scene = MachineScene::new(1);
    scene.prime(1);
    scene.refuse_at_audited(2);
    assert_eq!(phase_of(&scene), "Audited");
    assert_eq!(
        scene.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(scene.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(scene.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(scene.machine.audit_refusal(), None);
    assert_eq!(
        scene.machine.overload_cause(),
        Some(JointOverloadCause::Rearm)
    );
}

/// The re-arm arm, Auditing side: a native refusal at the audit step
/// latches Auditing with no subject-check refusal, so the cause is
/// `Rearm`, like an Audited frame.
#[test]
fn joint_overload_cause_types_auditing_refusal_without_subject_check() {
    use crate::inventory_semantics::{JointOverloadCause, SemanticRefusal};
    let mut scene = MachineScene::new(1);
    scene.prime(1);
    scene.scene.push(std::process::id(), 0, "C_CreateObject", 2);
    scene.reach_auditing();
    scene.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable
    );
    assert_eq!(phase_of(&scene), "Auditing");
    assert_eq!(scene.machine.audit_refusal(), None);
    assert_eq!(
        scene.machine.overload_cause(),
        Some(JointOverloadCause::Rearm)
    );
}

/// Each watchdog trip types its own arm on a latched machine, and a
/// finish trip wins when both stand (the hold names the finish wedge
/// first, beside the running trip).
#[test]
fn joint_overload_cause_types_each_watchdog_trip() {
    use crate::inventory_semantics::{JointOverloadCause, SemanticRefusal};
    for (finish, audit, want) in [
        (true, false, JointOverloadCause::FinishWatchdog),
        (false, true, JointOverloadCause::AuditWatchdog),
        (true, true, JointOverloadCause::FinishWatchdog),
    ] {
        let mut scene = MachineScene::new(1);
        scene.native.fail_births = true;
        let pid = std::process::id();
        for seq in 1..=2u64 {
            scene.scene.push(pid, 0, "C_SignInit", seq);
        }
        scene.machine.begin_commit(true).unwrap();
        scene.reach_phase("Staging");
        {
            let (adapter, model) = scene
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .parts();
            let _ = adapter.stop(model);
        }
        assert_eq!(
            scene.service(1024).unwrap_err(),
            SemanticRefusal::Unavailable
        );
        if finish {
            scene.machine.pose_finish_no_progress_trip_for_test();
        }
        if audit {
            scene.machine.pose_audit_no_progress_trip_for_test();
        }
        assert_eq!(
            scene.machine.overload_cause(),
            Some(want),
            "finish trip {finish}, audit trip {audit}"
        );
    }
}

/// No cause without the frame: an Audited latch whose frame the
/// abandon already took (the re-arm's partial path) is not the
/// re-arm-admittable shape, so it types nothing.
#[test]
fn joint_overload_cause_ignores_frameless_audited_latch() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut scene = MachineScene::new(1);
    scene.prime(1);
    scene.refuse_at_audited(2);
    assert!(scene.machine.take_abandoned_frame().is_some());
    assert_eq!(phase_of(&scene), "Audited");
    assert_eq!(
        scene.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(scene.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(scene.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(
        scene.machine.overload_cause(),
        None,
        "a frameless Audited latch is not re-arm-admittable"
    );
}

/// No false green from a predating phase: the unlinked discovery reader
/// stops the lane without stepping, so its refusal latches at Audited
/// with the frame held but types no cause, even though the phase alone
/// is re-arm-shaped.
#[test]
fn joint_overload_cause_ignores_early_discovery_latch() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut fixture = MachineScene::unlinked(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
    fixture.machine.pose_no_progress_poll_for_test(true);
    fixture.reach_phase("Audited");
    let mut discovery = LiveMachineDiscovery::bytes(vec![vec![0; 17]]);
    discovery.fail_read = true;
    fixture.live_discovery = Some(discovery);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the failed reader latches the running machine"
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Audited",
        "the outside refusal latches at Audited"
    );
    assert!(
        fixture
            .machine
            .retained_consumer_progress_for_test()
            .is_some(),
        "the Audited phase holds its frame"
    );
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(
        fixture.machine.overload_cause(),
        None,
        "an early latch never types, whatever phase predates it"
    );
}

/// No false green from the audit subject check: an Auditing latch the
/// subject check caused names an invariant disagreement, never pressure,
/// so it types no cause even with the re-arm-shaped phase.
#[test]
fn joint_overload_cause_ignores_audit_subject_refusal() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut scene = MachineScene::new(1);
    scene.prime(1);
    scene.scene.push(std::process::id(), 0, "C_CreateObject", 2);
    scene.reach_auditing();
    scene
        .scene
        .real
        .scene
        .coordinator
        .pose_foreign_h3_hold_for_test();
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable
    );
    assert_eq!(phase_of(&scene), "Auditing");
    assert_eq!(
        scene.machine.audit_refusal(),
        Some("ForeignCapture"),
        "the foreign hold refuses the audit subject check"
    );
    assert_eq!(
        scene.machine.overload_cause(),
        None,
        "an audit subject-check refusal stays internal"
    );
}

/// No cause without a latch: after a re-arm consumes a staging latch,
/// the retained detail goes stale, and a fresh unlatched Staging phase
/// above it types nothing.
#[test]
fn joint_overload_cause_ignores_unlatched_staging_phase() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut scene = MachineScene::new(1);
    scene.prime(1);
    let pid = std::process::id();
    for seq in 2..=3u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    scene
        .scene
        .real
        .scene
        .coordinator
        .pose_incomplete_claim_scan_for_test();
    assert_eq!(
        scene.service(1024).unwrap_err(),
        SemanticRefusal::Unavailable
    );
    assert!(
        scene.rearm("semantic_unavailable").is_some(),
        "the staging latch re-arms"
    );
    assert!(
        scene.machine.staging_detail_for_test().is_some(),
        "the consumed latch leaves its detail stale"
    );
    for seq in 4..=5u64 {
        scene.scene.push(pid, 0, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.reach_phase("Staging");
    assert_eq!(
        scene.machine.disposition_reason(),
        None,
        "the fresh Staging phase is unlatched"
    );
    assert_eq!(
        scene.machine.overload_cause(),
        None,
        "no latch, no cause, however stale the detail"
    );
}

/// Push one bare CALL row (the live H8-absent shape: no journal
/// BEGIN/END enters the drain, so ingest opens no H8 entry).
fn push_bare_call(scene: &mut MachineScene, pid: u32, name: &str, seq: u64) {
    use p11scope_ebpf_common::object_journal::JournalRecord;
    let descriptors = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let (_, end) = scene.scene.encoded(pid, 0, name, seq);
    let payload =
        match p11scope_ebpf_common::object_journal::decode_journal_record(&end, &descriptors) {
            Some(JournalRecord::End(end)) => end.payload_base(),
            other => panic!("the shaped END decodes: {other:?}"),
        };
    scene
        .scene
        .drain
        .source_mut()
        .push_record(crate::events::record_bytes(&payload));
}
