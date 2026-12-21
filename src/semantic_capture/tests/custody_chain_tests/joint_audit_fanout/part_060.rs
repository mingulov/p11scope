
/// An exact-fit clear yields before Future settlement: one foreign
/// refused row shares the frame with an `AbandonReturnPending` wait, and
/// each one-unit seal pays exactly one scan unit (rows, then identities).
/// The final unit spends the last credit and must yield with no decision
/// — LocalPending, zero remaining, no wait, no advance — instead of
/// settling the Future at zero (which underflows the shared slice). The
/// next poll reuses the completed clear with zero new visits or units and
/// advances the Future with its paid decision credit. A two-credit
/// control with an odd paid-unit total decides without the extra yield.
#[test]
fn joint_seal_refused_exact_fit_yields_before_future_settlement() {
    use crate::semantics_objects::journal::SealWait;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    fn build_fixture(
        foreign_opens: usize,
        foreign_refused: usize,
    ) -> (
        CanonicalFanoutScene,
        IngestedJointQuantum,
        crate::semantics_objects::journal::SealStageCounts,
    ) {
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
        let frame = fixture.audited(2, 2, &BirthFault);
        assert!(
            frame.failure_for_test().is_none(),
            "clean audit: {:?}",
            frame.failure_for_test()
        );
        {
            let adapter = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut();
            if foreign_opens > 0 {
                adapter.populate_foreign_open_rows_for_test(foreign_opens);
            }
            if foreign_refused > 0 {
                adapter.populate_foreign_refused_rows_for_test(foreign_refused);
            }
        }
        let diagnosis = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .seal_stage_diagnosis();
        (fixture, frame, diagnosis)
    }

    // One-unit boundary: every paid unit (rows, then identities) yields,
    // the exact-fit yield spends the last unit, the next poll advances
    // the Future with zero new visits or units.
    let (foreign_opens, foreign_refused) = (0usize, 1usize);
    let (mut fixture, mut frame, diagnosis) = build_fixture(foreign_opens, foreign_refused);
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(
        diagnosis.refused_staged >= 1,
        "the row phase ends in its refused tail"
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
    let baseline_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let keys = ports.read().1.adapter().key_count_for_test();
    let bound = seal_poll_bound(total, keys, 1, 1);
    assert_eq!(
        frame.consumer_progress_for_test(),
        (2, 0, 0),
        "both consumers start pending"
    );
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "the scan finishes within its charge-model bound {bound}"
        );
        let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
        let before_units = ports.read().1.adapter().seal_scan_units_for_test();
        let before_unbound = ports
            .read()
            .1
            .adapter()
            .seal_stage_diagnosis()
            .unbound_staging;
        let mut remaining = 1;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
        assert_eq!(
            progress,
            Ok(QuantumSealProgress::LocalPending),
            "poll {polls} yields with no seal decision"
        );
        assert_eq!(remaining, 0, "a yielded poll spends its whole slice");
        assert_eq!(
            units, 1,
            "a budget-1 yielded poll pays exactly one scan unit"
        );
        assert!(
            visits <= 1,
            "a budget-1 yielded poll examines at most one row"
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
        if frame.seal_scan_for_test().is_some_and(|scan| scan.done) {
            break;
        }
    }
    let scan = frame.seal_scan_for_test().expect("held scan");
    let identities = scan.identities;
    assert!(identities > 0, "the clear scan aggregated its identities");
    assert_eq!(
        polls,
        total + identities + scan.prepaid,
        "the exact fit: one yielded poll per paid row, identity and prepaid unit"
    );
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_visits,
        total,
        "the clear scan visits every staged row once across its polls"
    );
    let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let before_units = ports.read().1.adapter().seal_scan_units_for_test();
    let mut remaining = 1;
    let progress = frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
    let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
    let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
    assert_eq!(
        progress,
        Ok(QuantumSealProgress::AwaitFutureInput),
        "the poll after exact-fit advances the Future"
    );
    assert_eq!(
        (visits, units),
        (0, 0),
        "reusing the completed clear visits no new rows and pays no scan unit"
    );
    assert_eq!(
        remaining, 0,
        "the Future advance charges its paid decision credit"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::AbandonReturnPending,
        "the wait names its gate"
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

    // Two-credit control: an odd paid-unit total (rows + identities;
    // foreign rows add rows, not identities) decides without the extra
    // yield, its final poll paying one scan unit plus the Future.
    let foreign_opens = usize::from((total + identities).is_multiple_of(2));
    let (mut fixture, mut frame, diagnosis) = build_fixture(foreign_opens, foreign_refused);
    let total = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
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
    let baseline_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let keys = ports.read().1.adapter().key_count_for_test();
    let bound = seal_poll_bound(total, keys, 2, 1);
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "the two-credit scan decides within its charge-model bound {bound}"
        );
        let before_units = ports.read().1.adapter().seal_scan_units_for_test();
        let mut remaining = 2;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
        assert!(
            units <= 2,
            "poll {polls} pays at most its two-unit budget: {units}"
        );
        if progress == Ok(QuantumSealProgress::AwaitFutureInput) {
            assert_eq!(
                (units, remaining),
                (1, 0),
                "the odd total's deciding poll pays its last scan unit plus the one-unit Future advance"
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
        assert_eq!(units, 2, "a yielded two-credit poll pays a full slice");
    }
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_visits,
        total,
        "the control visits every staged row once"
    );
    assert_eq!(
        frame.consumer_progress_for_test(),
        (1, 1, 1),
        "the control advances past the wait"
    );
}

/// A refused exact-fit barrier decides at zero: the same odd shape as
/// the clear twin but with its refused tail barring, each one-unit seal
/// yields until the final poll visits the barrier and waits
/// `UnboundStaging` as a retry (DeliveryReady, scan-only charge, no
/// advance). Unlike a clear, a barrier owes no settlement credit, so no
/// extra yield stands between the scan and its decision.
#[test]
fn joint_seal_refused_exact_fit_barrier_decides_at_zero() {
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
        adapter.populate_foreign_open_rows_for_test(1);
        adapter.populate_unbound_refused_barrier_row_for_test(frontier);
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
    let baseline_visits = ports.read().1.adapter().barrier_row_visits_for_test();
    let mut polls = 0usize;
    loop {
        assert!(
            polls < total + 2,
            "the bounded scan reaches its refused barrier"
        );
        let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
        let mut remaining = 1;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
        assert_eq!(visits, 1, "poll {polls} examines exactly one row");
        if progress == Ok(QuantumSealProgress::DeliveryReady)
            && ports.read().1.adapter().last_seal_wait() == SealWait::UnboundStaging
        {
            assert_eq!(
                visits,
                1 - remaining,
                "the deciding poll charges only its scan (a retry advances nothing)"
            );
            assert_eq!(remaining, 0, "the barrier scan spends its exact-fit credit");
            assert!(
                frame.active_seal_for_test().is_none(),
                "a retry holds no positive delivery"
            );
            break;
        }
        assert_eq!(
            progress,
            Ok(QuantumSealProgress::LocalPending),
            "poll {polls} yields before reaching the refused barrier"
        );
        assert_eq!(remaining, 0, "a yielded poll spends its whole slice");
        assert_eq!(
            ports.read().1.adapter().last_seal_wait(),
            SealWait::None,
            "a yielded poll waits on nothing yet"
        );
    }
    assert_eq!(
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_visits,
        total,
        "the refused barrier visits every staged row once to reach it"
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
}

/// Every seal pass shares one paid, resumable scan: 97 clear rows plus
/// an `AbandonReturnPending` wait, driven with one-unit seals. Each
/// yielded poll debits exactly one scan unit (one row or one identity,
/// resuming without rereading the prefix); the deciding poll debits none
/// and visits no row. Total units equal rows plus identities and total
/// row visits equal the staged table. The poll bound comes from the
/// charge model, never a bare constant.
#[test]
fn joint_seal_prebarrier_scans_share_barrier_cursor() {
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
        "the staging table holds past one slice of rows: {total}"
    );
    let scene_image = (image.task_cookie, image.exec_id);
    let bound = ports
        .read()
        .1
        .adapter()
        .seal_charge_bound_for_test(scene_image);
    let baseline_barrier = ports.read().1.adapter().barrier_row_visits_for_test();
    let baseline_units = ports.read().1.adapter().seal_scan_units_for_test();
    assert_eq!(
        frame.consumer_progress_for_test(),
        (2, 0, 0),
        "both consumers start pending"
    );
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "the one-credit scan decides within its charge-model bound {bound}"
        );
        let before_barrier = ports.read().1.adapter().barrier_row_visits_for_test();
        let before_units = ports.read().1.adapter().seal_scan_units_for_test();
        let mut remaining = 1;
        let progress =
            frame.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining);
        polls += 1;
        let barrier = ports.read().1.adapter().barrier_row_visits_for_test() - before_barrier;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
        if progress == Ok(QuantumSealProgress::AwaitFutureInput) {
            assert_eq!(
                barrier, 0,
                "the deciding poll reuses its completed scan with no new visits"
            );
            assert_eq!(units, 0, "the deciding poll debits no scan unit");
            assert_eq!(
                remaining, 0,
                "the Future advance charges its paid decision credit"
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
            units, 1,
            "poll {polls}: a one-unit yield debits exactly one scan unit"
        );
        assert!(
            barrier <= 1,
            "a budget-1 yielded poll examines at most one row"
        );
        assert_eq!(
            ports.read().1.adapter().last_seal_wait(),
            SealWait::None,
            "a yielded poll waits on nothing yet"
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
        ports.read().1.adapter().barrier_row_visits_for_test() - baseline_barrier,
        total,
        "the scan visits every staged row once across its polls"
    );
    let progress = frame.seal_scan_for_test();
    let (identities, prepaid) = progress.map_or((0, 0), |scan| (scan.identities, scan.prepaid));
    assert!(identities > 0, "the clear scan aggregated its identities");
    assert_eq!(
        ports.read().1.adapter().seal_scan_units_for_test() - baseline_units,
        total + identities + prepaid,
        "the scan pays exactly one unit per staged row, identity and prepaid unit (no rereads)"
    );
    assert_eq!(
        frame.consumer_progress_for_test(),
        (1, 1, 1),
        "the consumer advances past the wait"
    );
}

/// A failure-path yield that spent budget is progress at the
/// delivery seam; a yield with no spend stays stuck. A transient
/// take retry first records a real stale streak (1,
/// `BootstrapMismatch`) on the head consumer. Starved twin: zero
/// budget yields with no spend, counting stuck with the streak and
/// its cause standing. Draining twin: one unit per visit, and the
/// first spend counts progress, clearing the streak and its cause.
/// The park-cursor reset has its own unstreaked twin below, since
/// the broad fault settlement here already resets the park before
/// any delivery runs. Deleting only the stale-streak clears leaves
/// the seeded streak standing here.
#[test]
fn joint_failure_yielded_spend_counts_progress_at_delivery() {
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_audit::DeliverDiagnosis;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    fixture.push_two("C_SignInit", 3);
    fixture.push_two("C_SignInit", 4);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(6, 6, &fault);
    let h0 = fixture.scene.real.h0.clone();
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    // Transient-take preamble: the first seal fails its birth take
    // with partition contention, and the retry delivery records a
    // real stuck streak — the stale streak the spending delivery
    // below must clear.
    let mut takes = FailTakeOnce {
        inner: NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: false,
        },
        fail: true,
    };
    assert_eq!(
        frame.seal_next(&mut ports, &mut takes, &fault),
        Ok(QuantumSealProgress::DeliveryReady),
        "the contended take seals its retry for delivery"
    );
    assert!(
        takes.inner.seen.is_empty(),
        "the failed take reads no birth"
    );
    assert_eq!(
        frame.deliver_next(&mut ports),
        Ok(QuantumSealProgress::LocalPending),
        "the contended take retries"
    );
    drop(takes);
    let causes = frame.consumer_stuck_causes_for_test();
    assert_eq!(causes.len(), 2, "both consumers stay bound");
    assert_eq!(
        (causes[0].1, causes[0].2),
        (1, Some(JournalGap::BootstrapMismatch)),
        "the retry records a real stale streak and its cause"
    );
    // The fault cell saturates after the retry: the next seal fails
    // closed with a loss both feeds must drain through bounded visits.
    // (Saturation voids instead of absorbing; a plain move would absorb
    // under the fault-absorb contract and leave no failure to deliver.)
    fault.epoch.set(u64::from(u32::MAX) + 1);
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    assert_eq!(
        frame.seal_next(&mut ports, &mut births, &fault),
        Ok(QuantumSealProgress::DeliveryReady),
        "the moved collection seals its loss for delivery"
    );
    let causes = frame.consumer_stuck_causes_for_test();
    assert_eq!(
        (causes[0].1, causes[0].2),
        (1, Some(JournalGap::BootstrapMismatch)),
        "the stale streak stands across the second seal"
    );
    let mut diagnosis = DeliverDiagnosis::default();
    // Starved twin: zero budget yields with no spend.
    let mut remaining = 0;
    assert_eq!(
        frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
        Ok(QuantumSealProgress::DeliveryReady),
        "a no-spend yield still holds the delivery open"
    );
    assert_eq!(diagnosis.f_stuck, 1, "no spend counts stuck");
    assert_eq!(diagnosis.f_progress, 0, "no spend is not progress");
    let causes = frame.consumer_stuck_causes_for_test();
    assert_eq!(
        (causes[0].1, causes[0].2),
        (1, Some(JournalGap::BootstrapMismatch)),
        "a no-spend yield preserves the stale streak and its cause"
    );
    // Draining twin: one unit per visit until the first spend.
    for _ in 0..8 {
        if diagnosis.f_progress == 1 {
            break;
        }
        let mut remaining = 1;
        assert_eq!(
            frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
            Ok(QuantumSealProgress::DeliveryReady),
            "every pre-progress visit yields its delivery open"
        );
    }
    assert_eq!(
        diagnosis.f_progress, 1,
        "the first spend counts progress: {diagnosis:?}"
    );
    assert!(
        diagnosis.f_stuck >= 1,
        "the starved visit stays counted: {diagnosis:?}"
    );
    assert_eq!(
        diagnosis.f_visits,
        diagnosis.f_stuck + diagnosis.f_progress,
        "every visit yielded: stuck or progress, nothing else"
    );
    assert!(
        frame
            .consumer_stuck_causes_for_test()
            .iter()
            .all(|(_, streak, gap)| *streak == 0 && gap.is_none()),
        "the first spend clears the stale streak and its cause"
    );
    assert!(
        frame
            .consumer_states_for_test()
            .iter()
            .all(|(_, _, streak, parked)| *streak == 0 && !parked),
        "progress resets the streak and parks nothing"
    );
}

/// A spending failure-path yield resets the watchdog park cursors at
/// the delivery seam. Unstreaked head: no transient preamble, so a
/// one-unit park scan after the broad fault has settled examines the
/// head and yields mid-scan with `(1, 0)`, parking nothing. The
/// zero-budget visit preserves the cursor (no spend, still stuck);
/// the first spending yield resets it to `(0, 0)` — so the watchdog
/// never parks a feed that is draining. Removing only the
/// spending-yield `reset_park` leaves `(1, 0)` standing here.
#[test]
fn joint_failure_yielded_spend_resets_park_cursors_at_delivery() {
    use crate::semantics_objects::journal::joint_audit::{DeliverDiagnosis, ParkProgress};

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    fixture.push_two("C_SignInit", 3);
    fixture.push_two("C_SignInit", 4);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(6, 6, &fault);
    let h0 = fixture.scene.real.h0.clone();
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    // The fault cell saturates before any seal: the next seal fails
    // closed with a loss both feeds must drain through bounded visits.
    // (Saturation voids instead of absorbing; a plain move would absorb
    // under the fault-absorb contract and leave no failure to deliver.)
    fault.epoch.set(u64::from(u32::MAX) + 1);
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    assert_eq!(
        frame.seal_next(&mut ports, &mut births, &fault),
        Ok(QuantumSealProgress::DeliveryReady),
        "the moved collection seals its loss for delivery"
    );
    // Park cursors go nonzero after the broad settlement (which
    // already reset them once): a one-unit scan examines the
    // unstreaked head and yields mid-scan, parking nothing.
    assert_eq!(
        frame.park_stuck_consumers_bounded(&mut 1),
        ParkProgress::Yielded
    );
    assert_eq!(
        frame.park_cursors_for_test(),
        (1, 0),
        "the yielded scan leaves its resume cursor"
    );
    let mut diagnosis = DeliverDiagnosis::default();
    // Starved twin: zero budget yields with no spend, preserving the
    // park cursor.
    let mut remaining = 0;
    assert_eq!(
        frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
        Ok(QuantumSealProgress::DeliveryReady),
        "a no-spend yield still holds the delivery open"
    );
    assert_eq!(diagnosis.f_stuck, 1, "no spend counts stuck");
    assert_eq!(diagnosis.f_progress, 0, "no spend is not progress");
    assert_eq!(
        frame.park_cursors_for_test(),
        (1, 0),
        "a no-spend yield preserves the park cursor"
    );
    // Draining twin: one unit per visit until the first spend.
    for _ in 0..8 {
        if diagnosis.f_progress == 1 {
            break;
        }
        let mut remaining = 1;
        assert_eq!(
            frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
            Ok(QuantumSealProgress::DeliveryReady),
            "every pre-progress visit yields its delivery open"
        );
    }
    assert_eq!(
        diagnosis.f_progress, 1,
        "the first spend counts progress: {diagnosis:?}"
    );
    assert_eq!(
        frame.park_cursors_for_test(),
        (0, 0),
        "the first spend resets the park cursors"
    );
}
