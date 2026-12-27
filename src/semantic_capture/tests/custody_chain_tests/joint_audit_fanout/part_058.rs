
/// NB4: a scan delayed past the first call's initial scan
/// opportunity must not silently end the birth retry. File 0 was
/// loaded again, which is one more library with a key of its own. Its
/// scans fail, holding the machine in AwaitH0 with the routed
/// call waiting (the delay); the fault clears, the refresh
/// scan resolves the waiter, and the delayed call still
/// births — exactly once, like the undelayed control. A
/// silently-ended retry would leave only the birth of the first
/// load (or strand the waiter without its birth).
#[test]
fn joint_machine_delayed_scan_still_births_after_resolve() {
    fn drive(fault_file0: bool) -> (usize, Vec<(u32, String)>) {
        let mut fixture = MachineScene::new(2);
        fixture.prime(2);
        // Changed base/epoch forces scan interest on file 0.
        {
            let mut held = fixture.scene.real.h0.0.borrow_mut();
            let (base, epoch, global) = held.io.scan_input(0);
            held.io
                .scan_inputs
                .insert(0, (base + 0x20_000, epoch + 1, global));
            if fault_file0 {
                held.io.script.fail_file = Some(0);
            }
        }
        for (file, sequence) in [(0, 3), (1, 4)] {
            fixture
                .scene
                .push(std::process::id(), file, "C_SignInit", sequence);
        }
        // Drive until the machine holds AwaitH0 with file 0's
        // call route-waiting (the delay), or — without fault —
        // until it leaves AwaitH0 behind.
        for _ in 0..128 {
            fixture.service(1).unwrap();
            let held = fixture.scene.real.h0.0.borrow();
            let waiting = held.capture.work.awaiting.len();
            let phase = fixture.machine.diagnostic_snapshot_for_test().0;
            if fault_file0 && waiting == 1 && phase == "AwaitH0" {
                break;
            }
            if !fault_file0 && phase != "AwaitH0" {
                break;
            }
        }
        if fault_file0 {
            {
                let held = fixture.scene.real.h0.0.borrow();
                assert_eq!(
                    held.capture.work.awaiting.len(),
                    1,
                    "precondition: one route-waiting call holds the delay"
                );
            }
            assert_eq!(
                fixture.machine.diagnostic_snapshot_for_test().0,
                "AwaitH0",
                "precondition: the delay holds AwaitH0"
            );
            assert!(
                fixture
                    .machine
                    .retained_raw_for_test()
                    .unwrap()
                    .h0_waiting()
            );
            // The delay ends: file 0 scans normally from here,
            // and the refresh scan resolves the waiter (proving
            // the hold was scan-caused, not otherwise stuck).
            fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = None;
            for _ in 0..128 {
                fixture.service(1).unwrap();
                if fixture.scene.real.h0.0.borrow().capture.work.awaiting.is_empty() {
                    break;
                }
            }
            assert!(
                fixture.scene.real.h0.0.borrow().capture.work.awaiting.is_empty(),
                "the delayed scan resolves the waiter"
            );
        } else {
            assert_ne!(
                fixture.machine.diagnostic_snapshot_for_test().0,
                "AwaitH0",
                "precondition: the control never waits"
            );
        }
        fixture.published_labeled("nb4-delayed-scan", None);
        let feeds = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds();
        let outcomes = fixture
            .native
            .birth_outcomes
            .iter()
            .map(|(file, result)| {
                (
                    *file,
                    match result {
                        Ok(birth) => format!("birth({birth:?})"),
                        Err(reason) => format!("refused({reason:?})"),
                    },
                )
            })
            .collect();
        (feeds, outcomes)
    }

    let (control_feeds, control_outcomes) = drive(false);
    let control_births: Vec<_> = control_outcomes
        .iter()
        .filter(|(file, outcome)| *file == 0 && outcome.starts_with("birth("))
        .collect();
    assert_eq!(
        control_births.len(),
        2,
        "each load of file 0 has one birth: {control_outcomes:?}"
    );
    let (delayed_feeds, delayed_outcomes) = drive(true);
    let delayed_births: Vec<_> = delayed_outcomes
        .iter()
        .filter(|(file, outcome)| *file == 0 && outcome.starts_with("birth("))
        .collect();
    assert_eq!(
        delayed_births.len(),
        2,
        "the delayed call births exactly once more after its scan resolves: {delayed_outcomes:?}"
    );
    assert_eq!(
        delayed_feeds, control_feeds,
        "the delay changes no feed selection: \
         delayed outcomes={delayed_outcomes:?} control outcomes={control_outcomes:?}"
    );
}

/// A truly stuck waiter set (awaiting with no job, no retained hold and
/// no future deadline) must still be bounded: the guard expires the
/// waiters as unobserved and publishes the transaction with its joined
/// outcomes kept, instead of refusing the lane or yielding forever.
#[test]
fn joint_machine_h0_true_stall_without_job_expires_and_publishes() {
    let mut fixture = MachineScene::new(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_CreateObject", 1);
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = Some(0);
    for _ in 0..8 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                panic!("must not publish while scans refuse");
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                if fixture.machine.diagnostic_snapshot_for_test().0 == "AwaitH0" {
                    break;
                }
            }
            Err(reason) => {
                panic!(
                    "must reach AwaitH0 before injecting the stall: {reason:?} at {:?}",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "AwaitH0",
        "the stall is injected in AwaitH0",
    );
    {
        let mut held = fixture.scene.real.h0.0.borrow_mut();
        assert!(
            !held.capture.work.awaiting.is_empty(),
            "the injected stall needs awaiting tokens",
        );
        held.capture.work.jobs.clear();
        held.capture.retention.retained.clear();
    }
    let mut saw_trip = false;
    for pass in 0..50 {
        match fixture.service(1) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                assert!(
                    saw_trip,
                    "publishing a true stall must record the guard trip cause",
                );
                return;
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                if fixture.machine.h0_guard_trip_for_test().is_some() {
                    saw_trip = true;
                }
            }
            Err(reason) => {
                panic!(
                    "a true stall must expire and publish, not refuse: \
                     {reason:?} at {:?} after {pass} passes",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
        if saw_trip && fixture.machine.diagnostic_snapshot_for_test().0 == "Preparing" {
            assert_eq!(
                fixture.machine.h0_guard_trip_for_test(),
                Some("h0_no_progress_no_job_no_hold_expired"),
                "the trip names its specific cause",
            );
            break;
        }
    }
    assert!(
        saw_trip,
        "a true stall must trip the guard, still {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
    );
    for pass in 0..50 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => return,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => {
                panic!(
                    "must publish after the guard trip: {reason:?} at {:?} after {pass} passes",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    panic!(
        "a true stall must publish within a bound, still {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
    );
}

/// A stale guard-trip cause must clear on the next progressing merge:
/// both `note_h0_merge` reset sites (accumulated progress and
/// scan/job/hold signals) clear the cause alongside the idle count, so
/// the drive line never publishes a trip that never expired anything.
/// The posed cause stands in for the one the unreachable PendingQ trip
/// would leave behind.
#[test]
fn joint_machine_h0_stale_trip_clears_on_progress() {
    let mut fixture = MachineScene::new(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_CreateObject", 1);
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = Some(0);
    for _ in 0..8 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                panic!("must not publish while scans refuse");
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                if fixture.machine.diagnostic_snapshot_for_test().0 == "AwaitH0" {
                    break;
                }
            }
            Err(reason) => {
                panic!(
                    "must reach AwaitH0 before posing the stale cause: {reason:?} at {:?}",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "AwaitH0",
        "the stale cause is posed in AwaitH0"
    );
    // The posed cause is observable through the trip reader first:
    // the clear assertions below are not vacuous.
    fixture
        .machine
        .pose_h0_guard_trip_for_test(Some("h0_no_progress_no_job_no_hold_expired"));
    assert_eq!(
        fixture.machine.h0_guard_trip_for_test(),
        Some("h0_no_progress_no_job_no_hold_expired"),
        "the posed stale cause is observable"
    );
    // Site one: accumulated progress clears the cause. No merge can
    // accumulate `usize::MAX` outcomes and receipts, so this `before`
    // always takes the progress reset.
    assert!(
        !fixture.machine.note_h0_merge_for_test(
            Some((usize::MAX, usize::MAX)),
            false,
            false,
            false
        ),
        "a progressing merge must not trip"
    );
    assert_eq!(
        fixture.machine.h0_guard_trip_for_test(),
        None,
        "accumulated progress clears the stale cause"
    );
    // Site two: a real service with refused (but deadline-live) scans
    // resets through the signal arm and clears the re-posed cause.
    fixture
        .machine
        .pose_h0_guard_trip_for_test(Some("h0_no_progress_no_job_no_hold_expired"));
    match fixture.service(1) {
        Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
        other => panic!("a refused-scan pass must stay Pending: {other:?}"),
    }
    assert_eq!(
        fixture.machine.h0_guard_trip_for_test(),
        None,
        "a signaled merge clears the stale cause"
    );
}

/// A progressing PendingQ merge leaves the guard trip clear: the merge
/// appends its resolved outcomes, so the shared count resets and no
/// trip cause is recorded across it.
#[test]
fn joint_machine_h0_pending_q_progress_keeps_trip_clear() {
    let (mut fixture, observer, _foreign) = pending_h0_finish_fixture(false);
    let q = observe_pending_finish_q(&fixture, &observer);
    assert_eq!(
        fixture.machine.h0_guard_trip_for_test(),
        None,
        "no trip before the PendingQ merge"
    );
    // Resolve once: AwaitH0 becomes a retained PendingQ report, and the
    // merge appends the resolved outcomes (a progressing merge).
    fixture
        .resolve_pending_q(&q, observer.discovery_domain(), 1)
        .unwrap();
    assert_eq!(
        fixture.machine.h0_guard_trip_for_test(),
        None,
        "no trip across a progressing PendingQ merge"
    );
}

#[test]
fn joint_s1only_preexisting_image_ordinary_return_delivery_reproducer() {
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    let child = OwnedStoppedChild::new();
    let caller = fixture.scene.real.bind(
        child.id(),
        ImageIdentity {
            task_cookie: 74,
            exec_id: 0,
        },
        0,
    );
    let (mut begin, end) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_SignInit", 2);
    let original_ip = u64::from_le_bytes(begin[56..64].try_into().unwrap());
    begin[56..64].copy_from_slice(&(original_ip + 1).to_le_bytes());
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    fixture.scene.drain.source_mut().push_record(end.to_vec());
    fixture.scene.push(child.id(), 0, "C_SignInit", 1);
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(child.id(), caller, &[0]);
    fixture.scene.prepare_batch(batch, 2);
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original independent image taint: {reason:?}"));
    assert_eq!(
        coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .unwrap()
            .1,
        Err(AttestationRefusal::ImageTainted)
    );
    let (at, proof) = coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .unwrap();
    assert_eq!(at, 4);
    let proof = proof.expect("the unrelated S1Only subject has its retained exact key");
    assert!(
        coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .is_none()
    );
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let mut frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    let original = frame.original_failures_for_test().next().unwrap();
    assert_eq!(original.gap, JournalGap::ImageTainted);
    assert!(original.affects_proof_for_test(&proof));
    for target in &targets {
        let binding = fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(target.caller())
            .unwrap();
        assert_eq!(
            original.affects_domain(target.bootstrap().domain()),
            binding.image().task_cookie == 71
        );
    }
    assert_original_resource_loss_scope(&fixture, &mut frame, &targets, proof);
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    }
    let physical_counts = resource_fixture_physical_api_counts(&fixture);
    let association_owners = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .keyuse_for_test()
        .open()
        .clone();
    fixture.finish_bounded_batch(frame, false);
    assert_original_resource_loss_terminal(&fixture, &targets, proof, caller);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .keyuse_for_test()
            .open(),
        &association_owners,
        "loss delivery preserves the exact independent ordinary S1 operation identity and ticket"
    );
    assert_eq!(
        resource_fixture_physical_api_counts(&fixture),
        physical_counts,
        "semantic history loss never relabels or drops original physical API returns"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof)
    );
    fixture.scene.assert_claims(&[]);
    finish_resource_subject_operation(&mut fixture, child.id(), caller);
}

/// The live Firefox late-attach shape (fedora, 2026-11-06): a caller
/// born attach-observed whose only call inside the audited frontier
/// predates its birth cut, and which then stays idle. Its fresh seal
/// can only be grounded by its own future calls, so the frame must treat
/// it as waiting for input: the publication completes, nothing latches,
/// and the lane-wide no-progress bound never trips even past 6 s. The
/// caller's next real call then reduces through the lane.
#[test]
fn joint_machine_idle_fresh_birth_waits_as_future_input() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::BirthKind;
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    fixture.native.predating_births = true;
    fixture.push_quiet();
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!("the idle caller must never refuse the lane: {reason:?}"),
        }
    }
    assert!(
        fixture
            .native
            .birth_outcomes
            .iter()
            .any(|(file, result)| *file == 0 && *result == Ok(BirthKind::AttachObserved)),
        "precondition: the caller is born attach-observed: {:?}",
        fixture.native.birth_outcomes
    );
    assert!(
        published,
        "the idle fresh birth waits as future input; the frame still publishes: {:?}",
        fixture.machine.diagnostic_snapshot_for_test()
    );
    // Past the 6 s bound with the caller still idle: no trip, no latch.
    fixture.machine.set_finish_no_progress_since_for_test(Some(
        std::time::Instant::now() - std::time::Duration::from_secs(7),
    ));
    for n in 0..64 {
        if let Err(reason) = fixture.service(1) {
            panic!("idle poll {n} past the bound must not stop the lane: {reason:?}");
        }
    }
    assert!(audit_no_progress_gaps(&fixture).is_empty(), "no stop gap");
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
    // The browser signs at last: its own call reduces through the lane.
    let before = fixture.reduced_for(0);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("idle-then-sign", None);
    assert_eq!(
        fixture.reduced_for(0),
        before + 1,
        "the caller's later call reduces exactly once"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// An idle fresh birth that never calls again finishes cleanly: the
/// waiting Future consumer disposes with the frame, the finish
/// publishes with no no-progress gap, no trip and no disposition, the
/// reduced count is unchanged and nothing was ever staged.
#[test]
fn joint_machine_idle_fresh_birth_finish_with_waiting_caller_is_clean() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::BirthKind;
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    fixture.native.predating_births = true;
    fixture.push_quiet();
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!("the idle caller must never refuse the lane: {reason:?}"),
        }
    }
    assert!(
        fixture
            .native
            .birth_outcomes
            .iter()
            .any(|(file, result)| *file == 0 && *result == Ok(BirthKind::AttachObserved)),
        "precondition: the caller is born attach-observed: {:?}",
        fixture.native.birth_outcomes
    );
    assert!(
        published,
        "the idle fresh birth waits as future input; the frame still publishes: {:?}",
        fixture.machine.diagnostic_snapshot_for_test()
    );
    let before = fixture.reduced_for(0);
    let target = {
        let table = fixture.machine.retained_births_for_test();
        let mut found = None;
        for (candidate, _) in fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_history_targets()
        {
            if let Some(witness) = table.find_ready(&candidate)
                && witness.candidate.receipt.endpoint().file_slot == 0
            {
                found = Some(candidate);
                break;
            }
        }
        found.expect("the idle caller has a ready Joint target before finish")
    };
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_staged_count(&target),
        Some(0),
        "the idle caller stages nothing before finish"
    );
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let mut finish_published = false;
    for _ in 0..512 {
        match fixture.poll_finish(1).unwrap() {
            JointCommitProgress::Published(_) => {
                finish_published = true;
                break;
            }
            JointCommitProgress::Pending => {}
        }
    }
    assert!(
        finish_published,
        "finish publishes with the idle caller still waiting: {:?}",
        fixture.machine.diagnostic_snapshot_for_test()
    );
    assert!(
        no_progress_gaps(&fixture).is_empty(),
        "no joint finish no-progress gap: {:?}",
        no_progress_gaps(&fixture)
    );
    assert!(
        audit_no_progress_gaps(&fixture).is_empty(),
        "no joint audit no-progress gap: {:?}",
        audit_no_progress_gaps(&fixture)
    );
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert!(fixture.scene.real.lane.is_finished());
    assert_eq!(
        fixture.reduced_for(0),
        before,
        "finish preserves the idle caller reduced count"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_staged_count(&target),
        Some(0),
        "the idle caller has nothing staged to count"
    );
}

/// A seal whose bounded abandonment lacks its corroborating return
/// waits as future input: the return can only arrive in a later
/// quantum, so the immutable frame finishes (charging its barrier
/// scan plus the one-unit Future advance) and the consumer advances
/// to Future with the wait's stage gate counted — instead of
/// retrying into the lane-wide no-progress bound. Reverting the wait
/// to retry returns `DeliveryReady` here instead.
#[test]
fn joint_seal_abandon_return_pending_waits_as_future_input() {
    use crate::semantics_objects::journal::SealWait;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
    // One open call plus a healthy pair. The open call carries a
    // pending return: enough evidence for H0 to form the call, but a
    // pending return never corroborates — so the abandonment stages
    // uncorroborated.
    let (open, ordinary) =
        fixture
            .scene
            .encoded_with_rv(pid, 0, "C_SignUpdate", 2, pkcs11_types::CkRv::PENDING.0);
    let (held, complete) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let image = fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .get(target.caller())
        .unwrap()
        .image();
    let mut abandon = abandon_bytes(
        u64::from(pid),
        2,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        (image.task_cookie, image.exec_id),
    );
    abandon[24..32].copy_from_slice(&open[24..32]);
    abandon[48..52].copy_from_slice(&open[104..108]);
    abandon[56..64].copy_from_slice(&open[48..56]);
    let source = fixture.scene.drain.source_mut();
    source.push_record(open.to_vec());
    source.push_record(ordinary[24..392].to_vec());
    source.push_record(abandon.to_vec());
    source.push_record(held.to_vec());
    source.push_record(complete.to_vec());
    let mut frame = fixture.audited(2, 2, &BirthFault);
    assert!(
        frame.failure_for_test().is_none(),
        "clean audit: {:?}",
        frame.failure_for_test()
    );
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let before = ports
        .read()
        .1
        .adapter()
        .seal_stage_diagnosis()
        .abandon_return_pending;
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    let mut remaining = 10;
    assert_eq!(
        frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining),
        Ok(QuantumSealProgress::AwaitFutureInput),
        "the uncorroborated bound waits as future input"
    );
    let scan = frame
        .seal_scan_for_test()
        .expect("the frame holds its finished scan");
    assert!(scan.done && scan.identities > 0, "{scan:?}");
    assert_eq!(
        remaining,
        10 - (total + scan.identities + scan.prepaid) - 1,
        "the finished frame pays one unit per row, identity and prepaid unit plus the one-unit Future advance"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::AbandonReturnPending,
        "the wait names its gate"
    );
    assert_eq!(
        ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .abandon_return_pending,
        before + 1,
        "the wait counts its stage gate"
    );
    assert_eq!(
        frame.consumer_progress_for_test(),
        (1, 1, 1),
        "the consumer advances past the wait"
    );
    assert!(
        frame.active_seal_for_test().is_none(),
        "a Future wait sets no active delivery"
    );
    let waiting = frame
        .consumer_states_for_test()
        .into_iter()
        .find(|(id, _, _, _)| *id == target.id())
        .expect("the abandoned key stays bound");
    assert_eq!(waiting.1, "Future");
    assert_eq!(waiting.2, 0, "no stuck streak on a wait");
}

/// A seal at an unchanged frontier (everything already sealed, no new
/// history) waits as future input instead of succeeding vacuously:
/// only the caller's future calls can ground new authority. The
/// repeat counts its floors gate and charges its barrier scan plus
/// the one-unit Future advance.
#[test]
fn joint_seal_floors_past_frontier_waits_as_future_input() {
    use crate::semantics_objects::journal::SealWait;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let mut frame = fixture.audited(2, 2, &BirthFault);
    fixture.seal_replay_head(&mut frame, &BirthFault);
    fixture.finish_bounded_batch(frame, false);
    // No new records: the next frame seals at the unchanged frontier.
    let mut frame = fixture.audited(0, 0, &BirthFault);
    assert!(
        frame.failure_for_test().is_none(),
        "clean audit: {:?}",
        frame.failure_for_test()
    );
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let before = ports
        .read()
        .1
        .adapter()
        .seal_stage_diagnosis()
        .floors_past_frontier;
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    let mut remaining = 10;
    assert_eq!(
        frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining),
        Ok(QuantumSealProgress::AwaitFutureInput),
        "the repeat at an unchanged frontier waits as future input"
    );
    let scan = frame
        .seal_scan_for_test()
        .expect("the frame holds its finished scan");
    assert!(
        scan.done,
        "the floors wait decides on a finished scan: {scan:?}"
    );
    assert_eq!(
        remaining,
        10 - (total + scan.identities + scan.prepaid) - 1,
        "the finished frame pays one unit per row, identity and prepaid unit plus the one-unit Future advance"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::FloorsPastFrontier,
        "the wait names its gate"
    );
    assert_eq!(
        ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .floors_past_frontier,
        before + 1,
        "the wait counts its stage gate"
    );
    assert_eq!(
        frame.consumer_progress_for_test(),
        (1, 1, 1),
        "the consumer advances past the wait"
    );
    assert!(
        frame.active_seal_for_test().is_none(),
        "a Future wait sets no active delivery"
    );
}
