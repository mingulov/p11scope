
/// Carried stale interests break tick quiet too: the note must still
/// disclose, so a stale-only report stages instead of skipping.
#[test]
fn joint_take_refresh_stale_breaks_tick_quiet() {
    let report = TickReport {
        take_refresh_stale: 1,
        ..Default::default()
    };
    assert!(
        !report.is_quiet(),
        "carried stale interests are evidence, never quiet"
    );
    assert!(
        TickReport::default().is_quiet(),
        "control: an empty report stays quiet"
    );
}

/// A refresh scan offers no birth: with the retry armed (as after
/// a reseed re-arm), the refresh continuation carries no birth
/// cut, and the next real sighting still births.
#[test]
fn joint_partition_refresh_offers_no_birth() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .is_err(),
        "live ahead of the scan races the take"
    );
    harness.capture.rearm_image_for_reseed(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut raw = harness.collect();
    let mut report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("an empty tick still refreshes");
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    let receipts = report.take_current();
    assert!(
        !receipts.is_empty(),
        "the refresh scan publishes its receipt"
    );
    for receipt in receipts {
        assert!(
            receipt.into_birth_candidate().is_err(),
            "a refresh scan offers no birth"
        );
    }
    harness.io.global = 2;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (mut report, _) = harness.route(&mut raw);
    let candidate = report
        .take_current()
        .pop()
        .expect("a current receipt for the sighting")
        .into_birth_candidate();
    assert!(
        candidate.is_ok(),
        "the offer survived the refresh for its real sighting"
    );
}

/// A cadence step re-observes a take-raced key without a tick:
/// the seal stalled in Audited queues the interest, the step
/// scans it, the router follows current truth, and the retried
/// take validates. The step counts its scans beside the
/// seal-bootstrap arms.
#[test]
fn joint_take_refresh_sweep_recovers_raced_take() {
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
    assert_eq!(harness.capture.take_refresh_scans(), 0);
    let scans_before = harness.io.attempts.len();
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        harness.io.attempts.len() > scans_before,
        "the sweep re-observes the key without a tick"
    );
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(
        harness.capture.take_refresh_scans(),
        1,
        "the sweep counts its scans"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the sweep drains the interest"
    );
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

/// A stale cadence-step interest drops silently (charged): an
/// attachment slot that no longer resolves never reaches the
/// scan, and the step still consumes the interest.
#[test]
fn joint_take_refresh_sweep_drops_stale_slot() {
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
    let mut budget = 10;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 9, "the rejected lookup still spends its credit");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the step consumes the interest"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "a stale slot never scans"
    );
    assert_eq!(harness.capture.take_refresh_scans(), 0);
    assert!(
        report.observations.is_empty(),
        "no scan means no observation"
    );
}

/// A cadence step preserves its unscanned interest for the next
/// pass: with the cap at one and two queued keys, exactly one
/// scans and the other stays queued instead of dropping.
#[test]
fn joint_take_refresh_sweep_preserves_unscanned_for_next_pass() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let sibling = harness
        .io
        .endpoints
        .as_ref()
        .expect("scripted endpoints")
        .iter()
        .find(|(_, endpoint)| endpoint.file_slot == 1)
        .map(|(slot, _)| *slot);
    let sibling_slot = match sibling {
        Some(slot) => slot,
        None => {
            // Plan numbering owns the low slots (the receipt's own
            // endpoint among them): take a free slot instead of a
            // hardcoded one that could overwrite it.
            let endpoints = harness.io.endpoints.as_ref().expect("scripted endpoints");
            let mut slot = endpoints
                .keys()
                .max()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if slot == receipt.attachment_slot {
                slot = slot.saturating_add(1);
            }
            let endpoint = crate::semantic_capture::Endpoint {
                object: crate::discovery::identity::PinnedObjectId(1),
                file_slot: 1,
                offset: 0x1200,
            };
            harness
                .io
                .endpoints
                .as_mut()
                .expect("scripted endpoints")
                .insert(slot, endpoint);
            slot
        }
    };
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    harness
        .capture
        .request_partition_refresh(receipt.image, 1, sibling_slot, receipt.pin.pid());
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 2);
    harness.capture.limits.scans = 1;
    let scans_before = harness.io.attempts.len();
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(budget < 64, "the step spends its credits");
    assert_eq!(
        harness.io.attempts.len(),
        scans_before + 1,
        "the step stops at the shared scan cap"
    );
    assert_eq!(report.scans, 1);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "the unscanned interest stays for the next pass"
    );
    // The next eligible step scans the queued key.
    budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the next pass resumes the queue");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        0,
        "the resume drains the queue"
    );
}

/// A cadence step with no queued interests scans nothing,
/// spends nothing and counts nothing: stalled seals that never
/// raced a take keep their behavior exactly.
#[test]
fn joint_take_refresh_sweep_no_interests_no_scan() {
    let (mut harness, _, _) = birth_sealed_witness();
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 0);
    let scans_before = harness.io.attempts.len();
    let mut budget = 10;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 10, "an idle step spends nothing");
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "no interests means no scan"
    );
    assert_eq!(harness.capture.take_refresh_scans(), 0);
    assert!(
        report.observations.is_empty() && report.scans == 0,
        "an idle step reports nothing"
    );
}

/// A cadence step spends one credit per pass: with two queued
/// keys and one credit, exactly one scans and the other stays
/// for the next credited pass.
#[test]
fn joint_take_refresh_sweep_budgeted_single_step_per_pass() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let sibling = harness
        .io
        .endpoints
        .as_ref()
        .expect("scripted endpoints")
        .iter()
        .find(|(_, endpoint)| endpoint.file_slot == 1)
        .map(|(slot, _)| *slot);
    let sibling_slot = match sibling {
        Some(slot) => slot,
        None => {
            // Plan numbering owns the low slots (the receipt's own
            // endpoint among them): take a free slot instead of a
            // hardcoded one that could overwrite it.
            let endpoints = harness.io.endpoints.as_ref().expect("scripted endpoints");
            let mut slot = endpoints
                .keys()
                .max()
                .copied()
                .unwrap_or(0)
                .saturating_add(1);
            if slot == receipt.attachment_slot {
                slot = slot.saturating_add(1);
            }
            let endpoint = crate::semantic_capture::Endpoint {
                object: crate::discovery::identity::PinnedObjectId(1),
                file_slot: 1,
                offset: 0x1200,
            };
            harness
                .io
                .endpoints
                .as_mut()
                .expect("scripted endpoints")
                .insert(slot, endpoint);
            slot
        }
    };
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    harness
        .capture
        .request_partition_refresh(receipt.image, 1, sibling_slot, receipt.pin.pid());
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 2);
    let scans_before = harness.io.attempts.len();
    // One credit buys one leaf: the pick and its storage read. The
    // cursor holds the picked key; the other stays queued.
    let mut budget = 1;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 0, "the step spends its one credit");
    assert_eq!(report.scans, 0, "one credit cannot buy a scan");
    assert_eq!(harness.io.attempts.len(), scans_before);
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "the second key stays queued while the cursor holds the first"
    );
    assert!(harness.capture.has_queued_take_refresh());
    // An exhausted credit resumes nothing.
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 0, "an exhausted credit scans nothing");
    assert_eq!(harness.io.attempts.len(), scans_before);
    // A credited pass resumes the held key and finishes only it.
    budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the resumed key scans once");
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "at most one interest starts per pass"
    );
    budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the next pass takes the other key");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the resume drains the queue"
    );
}

/// An exhausted credit preserves every interest with zero new
/// I/O: the step returns before the storage read, audit,
/// endpoint lookup and scan.
#[test]
fn joint_take_refresh_sweep_exhausted_budget_preserves_without_io() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    harness.io.spy = NativeSpy::default();
    let mut budget = 0;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 0, "an exhausted step spends nothing more");
    assert_eq!(report.scans, 0, "an exhausted credit scans nothing");
    assert_eq!(
        harness.io.spy.leaves(),
        0,
        "an exhausted credit reads no storage, health, attachment or custody"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "an exhausted credit does zero new I/O"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "an exhausted credit preserves the interest"
    );
    assert_eq!(harness.capture.take_refresh_scans(), 0);
}

/// A past service deadline preserves every interest with zero
/// new I/O, exactly as an exhausted credit does.
#[test]
fn joint_take_refresh_sweep_past_deadline_preserves_without_io() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    assert_eq!(harness.capture.refresh_interest_count_for_test(), 1);
    let scans_before = harness.io.attempts.len();
    harness.io.spy = NativeSpy::default();
    let mut budget = 10;
    let deadline = harness.io.now();
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 10, "a past deadline spends nothing");
    assert_eq!(report.scans, 0, "a past deadline scans nothing");
    assert_eq!(
        harness.io.spy.leaves(),
        0,
        "a past deadline reads no storage, health, attachment or custody"
    );
    assert_eq!(
        harness.io.attempts.len(),
        scans_before,
        "a past deadline does zero new I/O"
    );
    assert_eq!(
        harness.capture.refresh_interest_count_for_test(),
        1,
        "a past deadline preserves the interest"
    );
}

/// A cadence scan clamps its window to the service deadline:
/// the attempt never runs past the machine's remaining budget
/// window.
#[test]
fn joint_take_refresh_sweep_clamps_scan_to_service_deadline() {
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_millis(1);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1, "the clamped step still attempts its key");
    let (_, attempt_deadline) = harness
        .io
        .attempts
        .last()
        .copied()
        .expect("one scan attempt");
    assert!(
        attempt_deadline <= deadline,
        "the attempt window clamps to the service deadline"
    );
}

/// Race the sealed birth's take against global churn, so its key is
/// queued for a cadence refresh that has real work to do (the frozen
/// router missed a continuation).
fn raced_refresh_witness() -> (
    JointBirthHarness,
    RetainedBirthWitness,
    crate::semantics_objects::journal::tests::NativeBirthRows,
) {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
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
    assert!(
        harness.capture.has_queued_take_refresh(),
        "precondition: the raced take queued its key"
    );
    // Count only the cadence's own leaves from here.
    harness.io.spy = NativeSpy::default();
    harness.io.attempts.clear();
    (harness, witness, rows)
}

/// Native leaves the scripted I/O performed so far, scans included.
fn cadence_leaves(io: &ScriptIo) -> usize {
    io.spy.leaves() + io.attempts.len()
}

/// Fill the capture with more than one stride of table entries the
/// cadence must not walk under one credit: pending records awaiting a
/// join and non-current bindings of other tasks.
fn seed_tables_past_stride(harness: &mut JointBirthHarness, entries: u64) {
    for index in 0..entries {
        harness.io.call(1_000 + index, 0);
        let record = harness.io.records.pop_back().expect("scripted call");
        harness.capture.work.awaiting.insert(
            u64::MAX / 2 + index,
            Awaiting {
                record,
                endpoint: None,
                collected_origin: None,
            },
        );
        harness.capture.tasks.bindings.insert(
            1_000 + index,
            TaskBinding {
                domain: harness.capture.router.domain(),
                image: ImageIdentity {
                    task_cookie: 1_000 + index,
                    exec_id: 0,
                },
                program: None,
                pin: Arc::new(PidPin::open(std::process::id()).unwrap()),
                current: false,
            },
        );
    }
}

/// Every native leaf of a cadence refresh is paid for before it runs:
/// one credit per pass never buys more than one storage read, health
/// read, readback or side stride, custody check or scan, yet the
/// cursor still converges, re-observes the key and lets the retried
/// take validate. The pin comes from the key's canonical binding, so
/// production's empty target slice is posed and never consulted.
#[test]
fn joint_take_refresh_cadence_pays_each_native_leaf_first() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.targets_absent = true;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    let mut passes = 0;
    while harness.capture.has_queued_take_refresh() {
        passes += 1;
        assert!(passes <= 64, "the cursor converges one credit at a time");
        let before = cadence_leaves(&harness.io);
        let mut budget = 1;
        let report =
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
        let spent = 1 - budget;
        let leaves = cadence_leaves(&harness.io) - before;
        assert!(
            leaves <= spent,
            "pass {passes}: {leaves} native leaves on {spent} credit"
        );
        observations.extend(report.observations);
    }
    assert!(
        harness.io.spy.readback_max_stride.get() <= 64
            && harness.io.spy.side_max_stride.get() <= 64,
        "no stride reads more than one credit's entries"
    );
    assert_eq!(observations, vec![ObserveOutcome::Continued]);
    assert_eq!(harness.capture.take_refresh_scans(), 1);
    assert_eq!(
        harness.io.spy.target.get(),
        0,
        "the cadence never resolves its pin through the tick's targets"
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
}

/// A healthy cadence refresh does no whole-table work under one
/// credit: with more than a stride of pending records and bindings,
/// no pass walks more entries than its credits pay for, and the
/// already-bound key refreshes without the pin's binding walk.
#[test]
fn joint_take_refresh_cadence_walks_no_table_past_its_credit() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    seed_tables_past_stride(&mut harness, 100);
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    let mut passes = 0;
    while harness.capture.has_queued_take_refresh() {
        passes += 1;
        assert!(passes <= 64, "the cursor converges");
        let before = harness.capture.probe.walk_units;
        let mut budget = 1;
        let report =
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
        let spent = 1 - budget;
        let walked = harness.capture.probe.walk_units - before;
        assert!(
            walked <= 64 * spent,
            "pass {passes}: walked {walked} entries on {spent} credit"
        );
        observations.extend(report.observations);
    }
    assert_eq!(observations, vec![ObserveOutcome::Continued]);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the retried take validates against current truth");
}

/// A cadence health read that sees the fault era move does no table
/// work and applies nothing: with a populated pending queue it emits
/// no invalidation or resolution, withholds all evidence, keeps the
/// key, and leaves the move to the next tick's audit.
#[test]
fn joint_take_refresh_cadence_defers_moved_fault_to_the_tick() {
    let (mut harness, _, _) = raced_refresh_witness();
    seed_tables_past_stride(&mut harness, 100);
    harness.io.health.push_back(Ok(Health {
        fault: 1,
        sticky: 0,
    }));
    let walked = harness.capture.probe.walk_units;
    let scans = harness.io.attempts.len();
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        report.outcomes.is_empty(),
        "a moved era is not applied by the cadence"
    );
    assert!(report.current.is_empty() && report.observations.is_empty());
    assert_eq!(harness.io.attempts.len(), scans, "no scan after a move");
    assert_eq!(
        harness.capture.probe.walk_units, walked,
        "no table walk under the cadence credit"
    );
    assert!(
        harness.capture.has_queued_take_refresh(),
        "the key waits for a later step"
    );
}

/// A failed cadence health read does no table work either: no
/// coverage failure is applied from the cadence, nothing is emitted,
/// and the key waits.
#[test]
fn joint_take_refresh_cadence_defers_failed_health_to_the_tick() {
    let (mut harness, _, _) = raced_refresh_witness();
    seed_tables_past_stride(&mut harness, 100);
    harness.io.health.push_back(Err(scripted_health_error()));
    let walked = harness.capture.probe.walk_units;
    let raises = harness.io.raises;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(report.outcomes.is_empty(), "no coverage failure from here");
    assert_eq!(harness.io.raises, raises, "no fault raise from here");
    assert_eq!(harness.capture.probe.walk_units, walked);
    assert!(harness.capture.has_queued_take_refresh());
}

/// A scan that runs past the service window starts no post-scan
/// audit: the health read is not started after the window closed. The
/// finished result is held for a later step, which needs no new scan.
#[test]
fn joint_take_refresh_cadence_starts_no_audit_after_the_window() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.scan_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.attempts.len(), 1, "the window opened one scan");
    assert_eq!(
        harness.io.spy.health.get(),
        1,
        "only the pre-scan health read ran; none started after the window"
    );
    assert!(report.current.is_empty() && report.observations.is_empty());
    assert!(report.scan_refusals.is_empty());
    assert!(
        harness.capture.has_queued_take_refresh(),
        "a service yield keeps the key"
    );
    harness.io.scan_advance = Duration::ZERO;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    for _ in 0..8 {
        if !harness.capture.has_queued_take_refresh() {
            break;
        }
        let mut budget = 64;
        observations.extend(
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline)
                .observations,
        );
    }
    assert_eq!(observations, vec![ObserveOutcome::Continued]);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the later step recovers the take");
    assert_eq!(harness.io.attempts.len(), 1, "the late scan is used");
}

/// The storage reads bracket the scan they gate: each is paid and
/// window-checked like any leaf, and a pre-scan sample that overruns
/// the service window dispatches no scan and commits nothing.
#[test]
fn joint_take_refresh_cadence_yields_after_a_slow_storage_read() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.storage_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.spy.custody.get(), 1, "custody precedes it");
    assert_eq!(harness.io.spy.storage.get(), 1);
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(report.observations.is_empty(), "nothing commits after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
}

/// A health read that overruns the window starts no custody check or
/// scan, and keeps the key.
#[test]
fn joint_take_refresh_cadence_yields_after_a_slow_health_read() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.health_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.spy.health.get(), 1);
    assert_eq!(harness.io.spy.custody.get(), 0, "no custody check after it");
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
}

/// A custody check that overruns the window dispatches no scan, and
/// keeps the key.
#[test]
fn joint_take_refresh_cadence_yields_after_a_slow_custody_check() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.custody_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "custody runs through the seam"
    );
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
}

/// The cadence refreshes only the key's canonical binding: an interest
/// naming a moved exec generation of the bound task never scans and
/// is consumed.
#[test]
fn joint_take_refresh_cadence_refuses_a_mismatched_binding() {
    let (mut harness, witness, _) = birth_sealed_witness();
    harness.io.targets_absent = true;
    let receipt = &witness.candidate.receipt;
    let moved = ImageIdentity {
        task_cookie: receipt.image.task_cookie,
        exec_id: receipt.image.exec_id + 1,
    };
    harness.io.spy = NativeSpy::default();
    harness.io.attempts.clear();
    harness.capture.request_partition_refresh(
        moved,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        harness.io.attempts.is_empty(),
        "a moved generation never scans"
    );
    assert_eq!(harness.io.spy.storage.get(), 0, "nor reads anything");
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "the stale interest is consumed"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().dropped,
        1,
        "the consumed interest is a counted gap"
    );
    assert_eq!(
        report.take_refresh_stale, 1,
        "the stale pick joins the typed stale total"
    );
}

/// A binding that moves mid-cadence drops its interest at the custody
/// gate: custody never runs, nothing scans, and the loss joins the
/// typed shed total.
#[test]
fn joint_take_refresh_cadence_counts_custody_stage_binding_move_as_shed() {
    let (mut harness, _, _) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick, health and the first readback stride: safely short of the
    // custody gate with the interest still held.
    let mut budget = 3;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.take_refresh_shed, 0, "nothing refused yet");
    assert_eq!(report.take_refresh_stale, 0, "nothing dropped yet");
    assert_eq!(harness.io.spy.custody.get(), 0, "custody not yet run");
    assert!(harness.io.attempts.is_empty(), "no scan yet");
    assert!(
        harness.capture.has_queued_take_refresh(),
        "interest still held"
    );
    harness.io.endpoints = Some(std::collections::BTreeMap::new());
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        0,
        "custody never runs for a moved binding"
    );
    assert!(
        harness.io.attempts.is_empty(),
        "the moved binding never scans"
    );
    assert_eq!(harness.capture.take_refresh_counts().dropped, 1);
    assert_eq!(
        report.take_refresh_stale, 1,
        "the moved binding joins the typed stale total"
    );
}
