
/// A decided future wait settles without re-scanning staging: 97
/// retained rows on another image share the frame, the seal's
/// barrier scan visits every row once (past one 64-unit credit,
/// charged per row) and then waits `AbandonReturnPending`;
/// settlement advances as future input with zero terminal checks.
#[test]
fn joint_seal_future_wait_skips_terminal_scan_with_populated_staging() {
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
    // 97 retained rows on another image (above every cut, barring
    // nothing): an eager terminal check would read every one.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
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
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    let mut remaining = 1000;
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
        1000 - (total + scan.identities + scan.prepaid) - 1,
        "the finished frame pays one unit per row, identity and prepaid unit plus the one-unit Future advance"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::AbandonReturnPending,
        "the wait names its gate"
    );
    assert!(
        ports.read().1.adapter().seal_stage_diagnosis().open_staged > 64,
        "the staging table holds past one credit of rows"
    );
    assert_eq!(
        ports.read().1.adapter().awaits_terminal_checks_for_test(),
        0,
        "the decided wait settles with zero terminal checks"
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

/// Unbound staging stays retry (the control twin of the future-wait
/// seals) once its one grace frame is spent: a BEGIN in flight at the
/// first cut is that frame's future input, but the same BEGIN still
/// barring a later frame (it never returned) keeps retrying instead of
/// advancing — only a void sheds it — so the lane stays Pending and the lane-wide
/// no-progress bound trips past its deadline instead of publishing.
/// The wait names its gate and counts its stage counter. (A finished
/// foreign call is shed by S1 before any seal, so only the machine
/// layer — record-level collection — can stage the barrier; the
/// frame-level fixture collects call-level H0 only.)
#[test]
fn joint_seal_unbound_staging_stays_retry() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::SealWait;

    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    // The foreign child starts well after the lane attached.
    std::thread::sleep(std::time::Duration::from_millis(100));
    // A foreign call still in flight: no S1 call to shed, so the journal
    // keeps unbound staging that no bound key can account for.
    let _foreign = push_unbound_foreign_call(&mut fixture, 2, false);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    // The BEGIN in flight at the first cut is that frame's future input
    // (its one grace frame): the transaction publishes.
    fixture.published_labeled("in-flight-unbound-grace", None);
    // It never returns: the next frame it still bars retries.
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.reach_phase("Audited");
    for n in 0..8 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Pending) => {}
            other => panic!("the blocked seal stays Pending (poll {n}): {other:?}"),
        }
    }
    assert_eq!(
        unbound_staging(&fixture),
        std::collections::BTreeSet::from([(184, 0)]),
        "the foreign call is the only unbound staging"
    );
    let adapter = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter();
    assert_eq!(
        adapter.last_seal_wait(),
        SealWait::UnboundStaging,
        "the blocked seal waits on unbound staging"
    );
    assert!(
        adapter.seal_stage_diagnosis().unbound_staging >= 1,
        "the wait counts its stage gate"
    );
    assert_eq!(
        adapter.awaits_terminal_checks_for_test(),
        0,
        "a decided UnboundStaging barrier never re-scans staging at settle"
    );
    // Past the bound the retry-only seal refuses: it never publishes
    // as a future wait would.
    fixture.machine.set_finish_no_progress_since_for_test(Some(
        std::time::Instant::now() - std::time::Duration::from_millis(6_100),
    ));
    match fixture.service(1024) {
        Err(SemanticRefusal::Unavailable) => {}
        other => panic!("a retry-only seal past the bound must refuse: {other:?}"),
    }
    let gaps = audit_no_progress_gaps(&fixture);
    assert_eq!(gaps.len(), 1, "the stall is named once: {gaps:?}");
}

/// A clear staging table scans in bounded polls: 97 retained rows on
/// another image share the frame (above every cut, barring nothing),
/// and each ten-unit seal examines at most ten rows before yielding
/// with no decision — LocalPending, zero remaining, no wait, no
/// advance — until the final poll clears and waits
/// `AbandonReturnPending` as future input. Total examined rows equal
/// the staged table; a synchronous walk would decide in one poll
/// after reading every row uncharged.
#[test]
fn joint_seal_barrier_scan_yields_across_bounded_polls_when_clear() {
    use crate::semantics_objects::journal::SealWait;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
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
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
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
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(
        total > 64,
        "the staging table holds past one credit of rows: {total}"
    );
    // Setup may have probed the barrier on its small pre-populated
    // table; the seals below must visit exactly the populated table
    // once, measured from here.
    let baseline_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    assert_eq!(
        frame.consumer_progress_for_test(),
        (2, 0, 0),
        "both consumers start pending"
    );
    let keys = ports.read().1.adapter().key_count_for_test();
    let bound = seal_poll_bound(total, keys, 10, 1);
    let mut polls = 0;
    loop {
        assert!(
            polls < bound,
            "the bounded scan finishes within its charge-model bound {bound}"
        );
        let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
        let before_units = ports.read().1.adapter().seal_scan_units_for_test();
        let before_unbound = ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .unbound_staging;
        let mut remaining = 10;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
        assert!(
            visits <= units && units <= 10,
            "poll {polls} pays at most its ten-unit budget, one per row visited: {visits}/{units}"
        );
        if progress == Ok(QuantumSealProgress::AwaitFutureInput) {
            assert_eq!(
                units + 1,
                10 - remaining,
                "the deciding poll charges its paid scan units plus the one-unit Future advance"
            );
            assert_eq!(
                ports.read().1.adapter().last_seal_wait(),
                SealWait::AbandonReturnPending,
                "the wait names its gate"
            );
            break;
        }
        assert_eq!(
            progress,
            Ok(QuantumSealProgress::LocalPending),
            "poll {polls} yields with no seal decision"
        );
        assert_eq!(remaining, 0, "a yielded poll spends its whole slice");
        assert_eq!(
            units, 10,
            "a yielded poll pays a full slice of scan units before yielding"
        );
        assert_eq!(
            ports.read().1.adapter().last_seal_wait(),
            SealWait::None,
            "a yielded poll waits on nothing yet"
        );
        assert_eq!(
            ports
                .read()
                .1
                .adapter()
                .seal_stage_diagnosis()
                .unbound_staging,
            before_unbound,
            "a yielded poll counts no barrier gate"
        );
        assert_eq!(
            frame.consumer_progress_for_test(),
            (2, 0, 0),
            "a yielded poll advances no consumer"
        );
        assert!(
            frame.active_seal_for_test().is_none(),
            "a yielded poll sets no active delivery"
        );
    }
    assert!(
        polls > 1,
        "a populated table yields instead of deciding in one poll"
    );
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_visits,
        total,
        "the clear scan visits every staged row once across its polls"
    );
    assert_eq!(
        ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .unbound_staging,
        0,
        "a clear table never counts the barrier gate"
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

/// INV-2 seal credit (N5): the same populated table through the
/// machine entry. Each `seal_next_credited` call funds its barrier
/// scan from a fresh 64-unit slice (at most 64 scan units per call,
/// resuming across calls) while steps draw from the shared pool, at
/// most one per call; the scan still visits every staged row once.
#[test]
fn joint_seal_credited_scan_takes_fresh_64_unit_slice_per_call() {
    use crate::semantics_objects::journal::SealWait;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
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
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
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
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(
        total > 64,
        "the staging table holds past one credit of rows: {total}"
    );
    let baseline_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let mut steps = 10_000usize;
    let mut calls = 0;
    loop {
        assert!(calls < 64, "the bounded scan finishes within its polls");
        let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
        let before_units = ports.read().1.adapter().seal_scan_units_for_test();
        let before_steps = steps;
        let mut scan = crate::semantics_objects::journal::ScanSlices::one();
        let progress = frame.seal_next_credited(
            &mut ports,
            &mut births,
            &BirthFault,
            &mut scan,
            &mut steps,
        );
        calls += 1;
        let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
        let debited = before_steps - steps;
        assert!(
            visits <= units && units <= 64,
            "call {calls} pays at most its 64-unit slice, one per row visited: {visits}/{units}"
        );
        assert!(
            debited <= 1,
            "call {calls} debits at most one step credit: {debited}"
        );
        if progress == Ok(QuantumSealProgress::AwaitFutureInput) {
            assert_eq!(
                debited, 1,
                "the deciding call debits exactly one step credit for its advance"
            );
            break;
        }
        assert_eq!(
            progress,
            Ok(QuantumSealProgress::LocalPending),
            "call {calls} yields with no seal decision"
        );
        assert_eq!(
            units, 64,
            "a yielding call spends its full 64-unit slice before yielding"
        );
        assert_eq!(
            debited, 0,
            "a yielding call advances nothing, so it debits no step"
        );
    }
    assert!(
        calls > 1,
        "a populated table yields instead of one-shot deciding"
    );
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_visits,
        total,
        "the clear scan visits every staged row once across its calls"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::AbandonReturnPending,
        "the wait names its gate"
    );
}

/// A late barrier scans once and reuses its completed decision: 97
/// clear rows plus one unbound row at the end of the open table whose
/// END the frame already holds (settled unbound history), so
/// each ten-unit seal yields until the final poll visits the barrier
/// and waits `UnboundStaging` as a retry (DeliveryReady, no Future
/// charge, no advance). The next same-frame retry reuses the
/// completed Barrier with zero new visits and zero spend; restarting
/// the scan would reread every row on each retry.
#[test]
fn joint_seal_barrier_scan_reuses_completed_barrier_across_retries() {
    use crate::semantics_objects::journal::SealWait;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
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
    let frontier = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .consumed_through_for_test();
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        adapter.populate_foreign_open_rows_for_test(97);
        adapter.populate_unbound_settled_barrier_row_for_test(frontier);
    }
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
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(
        total > 64,
        "the staging table holds past one credit of rows: {total}"
    );
    let baseline_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let mut polls = 0;
    loop {
        assert!(
            polls < 20,
            "the bounded scan reaches its late barrier within twenty polls"
        );
        let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
        let mut remaining = 10;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
        assert!(
            visits <= 10,
            "poll {polls} examines at most its ten-unit budget: {visits}"
        );
        if progress == Ok(QuantumSealProgress::DeliveryReady)
            && ports.read().1.adapter().last_seal_wait() == SealWait::UnboundStaging
        {
            assert_eq!(
                visits,
                10 - remaining,
                "the deciding poll charges only its scan (a retry advances nothing)"
            );
            assert!(
                frame.active_seal_for_test().is_none(),
                "a retry holds no positive delivery"
            );
            break;
        }
        assert_eq!(
            progress,
            Ok(QuantumSealProgress::LocalPending),
            "poll {polls} yields before reaching the late barrier"
        );
        assert_eq!(remaining, 0, "a yielded poll spends its whole slice");
        assert_eq!(
            ports.read().1.adapter().last_seal_wait(),
            SealWait::None,
            "a yielded poll waits on nothing yet"
        );
    }
    assert!(
        polls > 1,
        "a late barrier over a populated table yields instead of deciding at once"
    );
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_visits,
        total,
        "the late barrier visits every staged row once to reach it"
    );
    assert_eq!(
        ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .unbound_staging,
        1,
        "the decided barrier counts its gate once"
    );
    assert_eq!(
        frame.consumer_progress_for_test(),
        (2, 0, 0),
        "a barrier retry advances no consumer"
    );
    assert_eq!(
        frame.deliver_next(&mut ports),
        Ok(QuantumSealProgress::LocalPending),
        "the barriered seal retries"
    );
    assert!(
        frame.active_seal_for_test().is_none(),
        "the retry clears its active delivery"
    );
    let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let mut remaining = 10;
    assert_eq!(
        frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining),
        Ok(QuantumSealProgress::DeliveryReady),
        "the same-frame retry re-decides its barrier"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::UnboundStaging,
        "the retry still waits on unbound staging"
    );
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - before_visits,
        0,
        "the retry reuses its completed barrier instead of rescanning"
    );
    assert_eq!(
        remaining, 10,
        "reusing the completed barrier spends no new scan work"
    );
    assert_eq!(
        ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .unbound_staging,
        2,
        "each retry still counts its barrier gate"
    );
}

/// Seal fix (round 8, live `comb20m1`/`diag5m`): an unbound BEGIN still
/// in flight at the frame's cut (a churn caller's `C_Initialize` whose
/// return lands in the next quantum) is future input, not a retry. The
/// immutable frame can never see that return, so retrying it ran 897
/// polls into the 6 s no-progress abandon and voided every Joint key
/// on the live soak. The frame now advances the consumer as Future,
/// keeps the barrier row and the key's staged calls untouched (no
/// attribution past the barrier), and records its one grace frame: the
/// same row barring a later frame retries toward the void shed. The
/// settled twin above keeps the retry.
#[test]
fn joint_seal_unbound_in_flight_barrier_advances_as_future_input() {
    use crate::semantics_objects::journal::SealWait;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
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
    let frontier = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .consumed_through_for_test();
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        adapter.populate_foreign_open_rows_for_test(97);
        adapter.populate_unbound_barrier_row_for_test(frontier);
    }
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
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(
        total > 64,
        "the staging table holds past one credit of rows: {total}"
    );
    let staged_before = ports.read().1.adapter().seal_stage_diagnosis().open_staged;
    let rows = staged_before as usize
        + ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .refused_staged as usize;
    // One unit per row and identity before the barrier decides, plus
    // the decision credit; the charge model bounds the polls.
    let poll_bound = rows * 2 + 2;
    let mut polls = 0;
    let progress = loop {
        assert!(
            polls < poll_bound,
            "decides within the charge model bound {poll_bound}"
        );
        let mut remaining = 1;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        if progress != Ok(QuantumSealProgress::LocalPending) {
            break progress;
        }
        assert_eq!(
            remaining, 0,
            "poll {polls}: a yielded poll spends its slice"
        );
    };
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::UnboundStaging,
        "the in-flight row still barriers the seal"
    );
    assert_eq!(
        progress,
        Ok(QuantumSealProgress::AwaitFutureInput),
        "an in-flight unbound barrier waits as future input instead of retrying"
    );
    let (_, future, _) = frame.consumer_progress_for_test();
    assert_eq!(future, 1, "the barriered consumer advances as Future");
    assert!(
        frame.active_seal_for_test().is_none(),
        "a Future wait sets no active delivery"
    );
    assert_eq!(
        ports.read().1.adapter().seal_stage_diagnosis().open_staged,
        staged_before,
        "the Future wait drops no staged row (no attribution past the barrier)"
    );
    // Its one grace frame is spent: the same row (still in flight)
    // barring a later frontier retries toward the void shed.
    let adapter = ports.read().1.adapter();
    assert!(
        adapter.take_unbound_in_flight_grace(frontier),
        "re-asking for the granted frame is idempotent"
    );
    assert!(
        !adapter.take_unbound_in_flight_grace(frontier + 1),
        "a row that already had its grace frame retries at a later frontier"
    );
}
