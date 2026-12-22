
/// A retained take refuses a changed live image as stale: the
/// process under the pin is no longer the birth's image, which
/// never heals, so the birth is dead (`WitnessStale`).
#[test]
fn joint_retained_take_refuses_changed_live_image_as_stale() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.current_image = ImageIdentity {
        task_cookie: 72,
        exec_id: 0,
    };
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a changed image breaks the birth");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}

/// A retained take refused under another capture names the drift:
/// the witness outlived its capture (`CaptureDrift`), so no take
/// under this capture can validate it.
#[test]
fn joint_retained_take_names_foreign_capture_drift() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let foreign = capture(&harness.io);
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &foreign,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a foreign capture refuses the take");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::CaptureDrift
    );
}

/// A retained take that outruns its scan slice names the deadline
/// (`TakeDeadline`): unknown, not negative.
#[test]
fn joint_retained_take_names_scan_slice_deadline() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.receipt_advance = Duration::from_millis(51);
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("an overrun take refuses");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::TakeDeadline
    );
}

/// A retained take whose live epochs raced past the receipt names
/// the race (`EpochDrift`): the next tick re-takes against current
/// truth.
#[test]
fn joint_retained_take_names_live_epoch_race() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 1,
        global: 5,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a raced take refuses");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
}

/// Every native receipt-state refusal maps through the take to its
/// own sub-cause: custody and attachment keep their owners, epoch
/// and deadline name the take condition, and a failed read stays
/// unclassified (`CurrentPartition`).
#[test]
fn joint_retained_take_maps_receipt_state_refusals() {
    use crate::attach::BirthObservationRefusal as TakeRefusal;
    let cases = [
        (CurrentReceiptRefusal::Custody, TakeRefusal::CustodyLost),
        (
            CurrentReceiptRefusal::Attachment,
            TakeRefusal::AttachmentMismatch,
        ),
        (CurrentReceiptRefusal::Epoch, TakeRefusal::EpochDrift),
        (CurrentReceiptRefusal::Deadline, TakeRefusal::TakeDeadline),
        (CurrentReceiptRefusal::Audit, TakeRefusal::CurrentPartition),
    ];
    for (posed, expected) in cases {
        let (mut harness, witness, mut rows) = birth_sealed_witness();
        harness.io.receipt_refusal = Some(posed);
        let refusal = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .expect_err("a refused read refuses the take");
        assert_eq!(refusal, expected, "receipt {posed:?} maps through the take");
    }
}

/// A take that races live truth requests a partition refresh for
/// its key, so the next tick re-observes it and the retried take
/// validates.
#[test]
fn joint_raced_take_requests_partition_refresh() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 1,
        global: 5,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    let receipt = &witness.candidate.receipt;
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    assert!(
        !harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file)
    );
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a raced take refuses");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "a raced take queues its key for refresh"
    );
}

/// A refresh requested by a raced take re-observes the key on the
/// next tick even with no new calls: the scan appends the
/// continuation the frozen router missed, and the retried take
/// validates against current truth.
#[test]
fn joint_partition_refresh_recovers_raced_take() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    // Global churn with no new call: the router never re-observes,
    // so live truth runs ahead of the frozen scan.
    harness.io.global = 1;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of the scan races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    let scans_before = harness.io.attempts.len();
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick still refreshes");
    assert!(
        harness.io.attempts.len() > scans_before,
        "the refresh re-observes the key"
    );
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
    assert_eq!(harness.capture.take_drift_tolerated(), 1);
}

/// Partition refresh interests deduplicate per key and stay
/// bounded: a repeat request renews, and beyond the pending cap
/// interests drop silently.
#[test]
fn joint_partition_refresh_interests_dedup_and_cap() {
    let (harness, _, _) = birth_sealed_witness();
    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    harness.capture.request_partition_refresh(image, 0, 1, 100);
    harness.capture.request_partition_refresh(image, 0, 2, 200);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "a repeat request renews one key"
    );
    assert!(harness.capture.has_refresh_interest_for_test(71, 0, 0));
    // Re-arm the per-pass creation budget while filling: the cap (not
    // the budget) is what this test pins.
    for (i, cookie) in
        (1000..(1000 + 2 * crate::discovery::instances::MAX_PENDING as u64)).enumerate()
    {
        if i % crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM == 0 {
            harness.capture.begin_refresh_interest_pass();
        }
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        crate::discovery::instances::MAX_PENDING,
        "interests stay capped"
    );
}

/// Interests are admitted by budget unit: the pass reports its queued
/// depth and resets the post-snapshot counter; fresh keys up to the
/// headroom create, past it they refuse with a typed pending count;
/// re-requests of queued keys take no unit.
#[test]
fn joint_refresh_interest_admission_spends_per_pass_budget() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (harness, _, _) = birth_sealed_witness();
    for cookie in 0..7u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(harness.capture.begin_refresh_interest_pass(), 7);
    for cookie in 100..100 + REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM,
        "headroom creates all land"
    );
    // Re-requests of queued keys take no unit: still refused past it.
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 0,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM,
        "the over-budget key never queues"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().dropped,
        1,
        "the refusal is a counted gap"
    );
    let mut report = TickReport::default();
    harness.capture.drain_pending_shed(&mut report);
    assert_eq!(
        report.take_refresh_shed, 1,
        "the refusal feeds the typed shed total"
    );
    let mut again = TickReport::default();
    harness.capture.drain_pending_shed(&mut again);
    assert_eq!(
        again.take_refresh_shed, 0,
        "each refusal discloses exactly once"
    );
    assert_eq!(
        harness.capture.begin_refresh_interest_pass(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM,
        "the next pass re-measures and re-arms"
    );
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        7 + REFRESH_POST_SNAPSHOT_HEADROOM + 1,
        "a fresh pass admits again"
    );
}

/// An ingress refusal discloses through the next tick report: fill
/// the headroom, drain it, refuse one more against the spent budget,
/// tick, and the typed shed carries exactly that refusal (the tick
/// flush call-site twin).
#[test]
fn joint_refresh_ingress_refusal_flushes_through_tick() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, _, _) = birth_sealed_witness();
    harness.capture.begin_refresh_interest_pass();
    for cookie in 0..REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "precondition: queue drained"
    );
    // The budget is spent (no re-arm): one more request refuses with
    // an empty queue behind it.
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the over-budget request never queues"
    );
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert_eq!(
        report.take_refresh_shed, 1,
        "the tick carries exactly the refused interest"
    );
}

/// An ingress refusal discloses through the next cadence report too:
/// refuse after draining, with nothing queued, and the sweep's
/// report still carries it (the sweep flush call-site twin).
#[test]
fn joint_refresh_ingress_refusal_flushes_through_sweep() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, _, _) = birth_sealed_witness();
    harness.capture.begin_refresh_interest_pass();
    for cookie in 0..REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "precondition: queue drained"
    );
    // The budget is spent (no re-arm): one more request refuses with
    // an empty queue behind it.
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.take_refresh_shed, 1,
        "the sweep carries the refused interest"
    );
}

/// Stop discloses its queued interests: everything still queued
/// counts into the stop report's typed shed, and the queue is empty
/// afterwards — nothing lingers uncounted past stop.
#[test]
fn joint_take_refresh_stop_counts_queued_interests() {
    let (mut harness, _, _) = birth_sealed_witness();
    for cookie in 0..3u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        3,
        "precondition: three queued"
    );
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_stale, 3,
        "queued interests all count as stale at stop"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "stop clears the queue"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "nothing waits past stop"
    );
}

/// Stop discloses its held interest too: a cadence-picked interest
/// counts alongside the queued remainder.
#[test]
fn joint_take_refresh_stop_counts_held_interest() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let cookie = receipt.image.task_cookie;
    for extra in 1..=2u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie + extra,
                exec_id: receipt.image.exec_id,
            },
            receipt.endpoint.file_slot,
            receipt.attachment_slot,
            receipt.pin.pid(),
        );
    }
    let queued_before = harness.capture.refresh_interest_count_for_test();
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 1;
    let sweep = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(sweep.take_refresh_shed, 0, "the pick refuses nothing yet");
    assert_eq!(sweep.take_refresh_stale, 0, "the pick drops nothing yet");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        queued_before - 1,
        "exactly one interest left the queue"
    );
    assert!(
        harness.capture.take_refresh_held.is_some(),
        "the missing interest is held, not dropped"
    );
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_stale, queued_before as u32,
        "held plus queued interests all count as stale at stop"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "nothing waits past stop"
    );
}

/// Post-stop creation is refused at ingress and the refusal discloses
/// through the production stop path: a stopped capture can never
/// drain, so requests fail closed instead of queueing into a dead
/// end, and a repeat stop carries the pending refusal (both stop
/// arms run the shared terminal drain).
#[test]
fn joint_take_refresh_post_stop_request_refuses_typed() {
    let (mut harness, _, _) = birth_sealed_witness();
    let first = harness.capture.stop();
    assert_eq!(
        first.take_refresh_shed, 0,
        "nothing pending at the terminal stop"
    );
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "nothing queues past stop"
    );
    let second = harness.capture.stop();
    assert_eq!(
        second.take_refresh_shed, 1,
        "the repeat stop discloses the post-stop refusal"
    );
    let third = harness.capture.stop();
    assert_eq!(
        third.take_refresh_shed, 0,
        "each refusal discloses exactly once"
    );
}

/// LOOP-RULE coverage: every [`PendingShedSides`] field drains through
/// the terminal routine into the stop report. Posed through an
/// exhaustive destructure (no `..`), the same shape as the drain: a
/// new side-counter field breaks compilation here until this twin
/// poses and counts it, and the `-D warnings` gate turns an unposed
/// (unused) binding into an error. Gutting the drain breaks the
/// value assert below, since the pose bypasses the drain.
#[test]
fn joint_pending_shed_drain_covers_every_side_counter() {
    use super::PendingShedSides;
    use std::sync::atomic::Ordering;
    let (mut harness, _, _) = birth_sealed_witness();
    let mut posed = 0u32;
    {
        let PendingShedSides { ingress_shed } = &harness.capture.pending_shed;
        ingress_shed.store(1, Ordering::Relaxed);
        posed += 1;
    }
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_shed, posed,
        "every posed side unit discloses through the terminal stop"
    );
    let again = harness.capture.stop();
    assert_eq!(
        again.take_refresh_shed, 0,
        "the terminal drain consumes what it carries"
    );
}

/// A final-quantum birth revalidation refused at admission (spent
/// pass budget, empty queue so no cadence sweep can rescue it)
/// discloses through the production stop report: the terminal drain
/// runs before invalidation. The review's reachable shape, end to
/// end through `stop()`.
#[test]
fn joint_stop_report_carries_refused_final_revalidation() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    // Spend the pass budget, then drain: the queue is empty with the
    // budget at 64 behind it, as after earlier interests drain.
    harness.capture.begin_refresh_interest_pass();
    for cookie in 100..100 + REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let drained = harness.capture.take_refresh_interests();
    assert_eq!(
        drained.len(),
        REFRESH_POST_SNAPSHOT_HEADROOM,
        "earlier interests drain first"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the queue is empty behind the spent budget"
    );
    // The final-quantum revalidation races live truth; admission
    // refuses its fresh key against the spent budget.
    harness.io.receipt_epochs = Some(CompleteEpochs {
        local: 1,
        global: 5,
        fault: 0,
        sticky: 0,
        record_flags: 0,
    });
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a raced take refuses");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the refused key never queues"
    );
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_shed, 1,
        "the terminal stop discloses the refused revalidation"
    );
}

/// Pending shed disclosure wakes the cadence predicate even with an
/// empty queue, so a mid-run refusal earns a sweep report instead of
/// waiting for stop; the terminal stop drain stays the backstop.
#[test]
fn joint_pending_shed_wakes_cadence_predicate() {
    use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
    let (mut harness, _, _) = birth_sealed_witness();
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "an idle capture rests"
    );
    harness.capture.begin_refresh_interest_pass();
    for cookie in 0..REFRESH_POST_SNAPSHOT_HEADROOM as u64 {
        harness.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            1,
            100,
        );
    }
    let _ = harness.capture.take_refresh_interests();
    harness.capture.request_partition_refresh(
        ImageIdentity {
            task_cookie: 9_999,
            exec_id: 0,
        },
        0,
        1,
        100,
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the queue is empty behind the refusal"
    );
    assert!(
        harness.capture.has_queued_take_refresh(),
        "pending shed is cadence work"
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.take_refresh_shed, 1,
        "the shed-only sweep carries the refusal"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the predicate rests once disclosure lands"
    );
}

/// Defensive twin: a sweep that meets a stopped capture with a held
/// interest still counts the drop. Unreachable through public flow
/// (stop clears the hold first); the pose proves the branch.
#[test]
fn joint_take_refresh_stopped_sweep_counts_posed_hold() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 1;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        harness.capture.take_refresh_held.is_some(),
        "one interest picked and held"
    );
    harness.capture.stopped = true;
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.take_refresh_stale, 1,
        "the defensive branch counts its stale drop"
    );
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the hold is gone"
    );
}

/// Predicate twin for the two requeue shed sites (tick drain and
/// cadence release): a full queue and a contended lock both refuse.
/// The call sites themselves are unreachable single-threaded (the
/// drain empties the queue and nothing refills it before the
/// requeue; cadence holds at most one interest outside a 1024-slot
/// queue), so this pins the predicate the increments hang on.
#[test]
fn joint_take_refresh_requeue_refuses_full_or_contended_queue() {
    let (harness, _, _) = birth_sealed_witness();
    let interest = RefreshInterest {
        image: ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        attachment_slot: 1,
        pid: 100,
    };
    {
        let mut queue = harness.capture.refresh_interests.lock().unwrap();
        for cookie in 0..crate::discovery::instances::MAX_PENDING as u64 {
            queue.queued.insert((cookie, 0, 0), interest);
        }
    }
    assert!(
        !harness
            .capture
            .requeue_refresh_interest((999_999, 0, 0), interest),
        "a full queue refuses the requeue"
    );
    {
        let _held = harness.capture.refresh_interests.lock().unwrap();
        assert!(
            !harness
                .capture
                .requeue_refresh_interest((999_998, 0, 0), interest),
            "a contended queue refuses the requeue"
        );
    }
}

/// A stale refresh interest drops silently: an attachment slot
/// that no longer resolves never reaches the scan.
#[test]
fn joint_partition_refresh_drops_stale_slot() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        99,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the drain consumes the interest"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "a stale slot never scans"
    );
}

/// A stale refresh interest sheds counted: the drain consumes it
/// and carries one unit to the batch's shed count for the stage gap.
#[test]
fn joint_partition_refresh_stale_slot_sheds_counted() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        99,
        receipt.pin.pid(),
    );
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick drains");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the drain consumes the interest"
    );
    assert_eq!(
        report.take_refresh_stale, 1,
        "the stale interest sheds one counted unit"
    );
}

/// Carried take-drain shed breaks tick quiet: shed is evidence, so a
/// shed-only report still stages instead of skipping as quiet.
#[test]
fn joint_take_refresh_shed_breaks_tick_quiet() {
    let report = TickReport {
        take_refresh_shed: 1,
        ..Default::default()
    };
    assert!(!report.is_quiet(), "carried shed is evidence, never quiet");
    assert!(
        TickReport::default().is_quiet(),
        "control: an empty report stays quiet"
    );
}

/// The witness and its capture over a child's pin, with the last live
/// read reaching record 10.
fn witness_over_child() -> (
    JointBirthHarness,
    RetainedBirthWitness,
    crate::semantics_objects::journal::SessionBirthEvidence,
    std::process::Child,
) {
    let (mut harness, mut witness, mut rows) = birth_sealed_witness();
    let evidence = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the live process proves the birth");
    witness.last_live.set(LastLiveBirth {
        evidence,
        through: crate::semantics_objects::journal::SealCut::scripted(0, 10).consumed,
        losses: Some(4),
    });
    let child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let pin = Arc::new(PidPin::open(child.id()).expect("pin the child"));
    witness.candidate.receipt.pin = pin.clone();
    harness
        .capture
        .bindings
        .get_mut(&witness.candidate.receipt.image.task_cookie)
        .expect("the witness is bound")
        .pin = pin;
    (harness, witness, evidence, child)
}

/// After the process ended, its last live proof answers for the records
/// it covers and for none after them.
#[test]
fn joint_take_after_exit_answers_only_up_to_the_last_live_read() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let (mut harness, witness, evidence, mut child) = witness_over_child();
    let healthy = p11scope_ebpf_common::JournalAdmissionControl::default();
    let mut settle = |frontier| {
        witness.settle_take(
            Err(Refusal::CustodyLost),
            &mut harness.io,
            Ok(healthy),
            &harness.capture,
            crate::semantics_objects::journal::SealCut::scripted(frontier, 20),
            None,
        )
    };
    // Alive: a lost custody stays lost, whatever was read before.
    assert_eq!(settle(10), Err(Refusal::CustodyLost));
    child.kill().expect("kill sleep");
    child.wait().expect("reap sleep");
    assert_eq!(settle(10), Ok(evidence));
    assert_eq!(settle(11), Err(Refusal::CustodyLost));
}

/// The process's end replaces only the reads it can no longer give: a
/// tripped latch, moved health or any other refusal still refuses.
#[test]
fn joint_take_after_exit_keeps_every_other_refusal() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let (mut harness, witness, _, mut child) = witness_over_child();
    child.kill().expect("kill sleep");
    child.wait().expect("reap sleep");
    let healthy = p11scope_ebpf_common::JournalAdmissionControl::default();
    let tripped = p11scope_ebpf_common::JournalAdmissionControl {
        failed: 1,
        ..healthy
    };
    let cut = crate::semantics_objects::journal::SealCut::scripted(10, 20);
    let settle = |harness: &mut JointBirthHarness, live, control| {
        witness.settle_take(Err(live), &mut harness.io, Ok(control), &harness.capture, cut, None)
    };
    assert_eq!(
        settle(&mut harness, Refusal::CustodyLost, tripped),
        Err(Refusal::LatchTripped)
    );
    for other in [Refusal::EpochDrift, Refusal::WitnessStale] {
        assert_eq!(settle(&mut harness, other, healthy), Err(other));
    }
    harness.capture.stopped = true;
    assert_eq!(
        settle(&mut harness, Refusal::CustodyLost, healthy),
        Err(Refusal::Stopped)
    );
}
