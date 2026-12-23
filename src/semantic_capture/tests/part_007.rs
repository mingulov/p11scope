
/// Lost custody drops its interest at the custody gate even though
/// the binding still resolves: the dead pin fails custody, and the
/// loss joins the typed shed total.
#[test]
fn joint_take_refresh_cadence_counts_lost_custody_as_shed() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let (mut harness, witness, _) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let cookie = receipt.image.task_cookie;
    // Drain any setup-queued interests first so the custody run and
    // the drop below belong to this test's interest alone.
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert!(
        !harness.capture.has_queued_take_refresh(),
        "precondition: setup interests drained"
    );
    let mut child = ChildGuard(
        std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let child_pid = child.0.id();
    let dead = std::sync::Arc::new(crate::process::PidPin::open(child_pid).unwrap());
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(!dead.still_the_same(), "precondition: the pin is dead");
    harness.capture.tasks.bindings.get_mut(&cookie).unwrap().pin = dead;
    harness.capture.request_partition_refresh(
        receipt.image,
        receipt.endpoint.file_slot,
        receipt.attachment_slot,
        child_pid,
    );
    harness.io.spy = NativeSpy::default();
    harness.io.attempts.clear();
    let dropped_before = harness.capture.take_refresh_counts().dropped;
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "custody ran and refused the dead pin"
    );
    assert!(
        harness.io.attempts.is_empty(),
        "nothing scans without custody"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().dropped,
        dropped_before + 1
    );
    assert_eq!(
        report.take_refresh_stale, 1,
        "the custody loss joins the typed stale total"
    );
}

/// A binding that moves after custody drops its interest at the scan
/// gate: the scan never runs, and the loss joins the typed shed total.
#[test]
fn joint_take_refresh_cadence_counts_scan_stage_binding_move_as_shed() {
    let (mut harness, _, _) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick through the pre-scan storage sample: held at the scan
    // gate with custody done and no scan yet.
    let mut budget = 9;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.take_refresh_shed, 0, "nothing refused yet");
    assert_eq!(report.take_refresh_stale, 0, "nothing dropped yet");
    assert_eq!(
        harness.io.spy.custody.get(),
        1,
        "custody ran, so the hold sits at the scan gate"
    );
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
        1,
        "no second custody run past the drop"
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

/// Drive the cadence with `budget` credits per pass until the
/// refresh work drains, collecting observations.
fn drain_cadence(harness: &mut JointBirthHarness, budget: usize) -> Vec<ObserveOutcome> {
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    for _ in 0..64 {
        if !harness.capture.has_queued_take_refresh() {
            return observations;
        }
        let mut credits = budget;
        observations.extend(
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut credits, deadline)
                .observations,
        );
    }
    panic!("the cadence did not converge");
}

/// A strided attachment proof resumes only under the link-registry
/// revision it started under: a moved registry restarts the readback
/// (counted) instead of finishing a mixed walk.
#[test]
fn joint_take_refresh_cadence_restarts_proof_on_moved_attachment() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick, health and the first readback stride.
    let mut budget = 3;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.spy.readback_strides.get(), 1);
    harness.io.attachment_revision += 1;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness.io.spy.readback_strides.get(),
        3,
        "the readback restarted from its first stride"
    );
    assert_eq!(harness.capture.take_refresh_counts().restarts, 1);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the re-proven refresh recovers the take");
}

/// A scan carried across a service yield commits only against the
/// router it was taken against: a foreign router change in between
/// withholds it (counted) and the key re-scans.
#[test]
fn joint_take_refresh_cadence_withholds_scan_after_foreign_router_change() {
    let (mut harness, _, _) = raced_refresh_witness();
    let deadline = harness.io.now() + Duration::from_secs(10);
    // Pick, health, two readback strides, three side strides, custody,
    // the pre-scan storage sample and the scan: the post-scan audit
    // waits for the next pass.
    let mut budget = 10;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.scans, 1);
    assert!(report.observations.is_empty());
    assert_eq!(harness.io.attempts.len(), 1);
    // Any other entry's mutable use of the router.
    harness.capture.router.note_storage_null(None);
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued],
        "only the re-scan is observed"
    );
    assert_eq!(harness.io.attempts.len(), 2, "the stale scan re-ran");
    assert_eq!(harness.capture.take_refresh_counts().restarts, 1);
}

/// An unproven attachment readback still re-observes the key for the
/// router but withholds the receipt, as the tick does.
#[test]
fn joint_take_refresh_cadence_withholds_receipt_on_failed_readback() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment);
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert!(
        report.current.is_empty(),
        "no receipt without the attachment"
    );
    assert_eq!(
        harness.io.spy.target_checks.get(),
        0,
        "no identity check for an unproven attachment"
    );
}

/// A storage_null move that lands between the pick and a resumed
/// scan still splits the load: the Q1(b) sample is tied to the scan
/// that supplies the epochs, never to an earlier pass.
#[test]
fn joint_take_refresh_cadence_splits_on_a_storage_move_after_the_pick() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (domain, image, file) = (receipt.domain, receipt.image, receipt.endpoint.file_slot);
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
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
    let deadline = harness.io.now() + Duration::from_secs(10);
    // The pick alone: the interest is held, nothing scanned yet.
    let attempts = harness.io.attempts.len();
    let mut budget = 1;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(budget, 0, "the pick spent the credit");
    assert_eq!(harness.io.attempts.len(), attempts, "no cadence scan yet");
    assert!(harness.capture.has_queued_take_refresh(), "the key is held");
    // The native miss arm counts storage_null, then globalizes.
    harness.io.storage_null = Some(6);
    harness.io.global = 3;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::New],
        "the resumed refresh mints past the storage move"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_ne!(old_ids, new_ids, "the mint moves to a different ID");
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("the old witness is stale after the mint");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
}

/// A storage_null miss that lands after the scan but before the
/// post-scan sample cannot be attributed to the scan's epochs: the
/// bracket withholds that proof (counted), and the re-scan mints from
/// post-move truth, so no later scan continues an instance minted
/// from the pre-move proof.
#[test]
fn joint_take_refresh_cadence_withholds_a_scan_bracketing_a_storage_move() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let (domain, image, file) = (receipt.domain, receipt.image, receipt.endpoint.file_slot);
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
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
    // The cadence scan seals global 2; the miss then counts storage
    // and globalizes before the post-scan sample.
    harness.io.after_scan = Some((Some(6), 3));
    let restarts = harness.capture.take_refresh_counts().restarts;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::New],
        "only the post-move re-scan is observed"
    );
    assert_eq!(
        harness.capture.take_refresh_counts().restarts,
        restarts + 1,
        "the bracketed proof is a counted withhold"
    );
    // A later refresh at the post-move epochs matches the minted entry
    // itself: nothing continued across the move.
    harness.capture.request_partition_refresh(
        image,
        file,
        receipt.attachment_slot,
        receipt.pin.pid(),
    );
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(domain, image, file),
        Some((false, false)),
        "no global-only continuation from a pre-move proof"
    );
}

/// An unreadable pre-scan sample never hides a counter move the
/// post-scan sample proves: the readable sample gates the
/// observation, so it fails closed and mints.
#[test]
fn joint_take_refresh_cadence_mints_on_a_move_after_an_unreadable_pre_sample() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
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
    // The pre-scan read fails; the counter reads 6 after the scan.
    harness.io.storage_null = None;
    harness.io.after_scan = Some((Some(6), 2));
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::New],
        "the proven move since the last observation mints"
    );
}

/// A refresh interest the tick drains but never reaches (its scan
/// quota went to pending work) stays queued for a later tick, which
/// re-observes it.
#[test]
fn joint_take_refresh_survives_a_saturated_tick() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let key = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let scans = harness.capture.limits.scans;
    harness.capture.limits.scans = 0;
    let report = harness.capture.tick_with(&mut harness.io).unwrap();
    assert_eq!(report.scans, 0, "the saturated tick scans nothing");
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "the unreached interest is kept"
    );
    harness.capture.limits.scans = scans;
    let report = harness.capture.tick_with(&mut harness.io).unwrap();
    assert_eq!(report.scans, 1, "the next tick re-observes the key");
    assert!(
        !harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "the attempt consumes the interest"
    );
    assert_eq!(harness.capture.take_refresh_counts().dropped, 0);
}

/// Scan ranges padded past one stride, the call's executable range
/// last, so each routing decision compares them all.
fn padded_ranges(padding: u64) -> Vec<MapRange> {
    let mut ranges: Vec<MapRange> = (0..padding)
        .map(|index| {
            let start = 0x1000_0000 + index * 0x2000;
            MapRange::new(start, start + 0x1000, 0x10_0000 + index * 0x1000, false)
        })
        .collect();
    ranges.push(MapRange::new(0x7000_0000, 0x7000_6000, 0, true));
    ranges
}

/// Route `rows` genuine pending calls for the harness key, stamped at
/// the scripted epochs (newer than any observation, so they wait).
fn seed_pending_joins(harness: &mut JointBirthHarness, rows: u64) {
    let (_, endpoint) = harness.fixture.endpoint_for("C_CreateObject");
    let stamp = InstanceStamp {
        flags: instance::STAMP_VALID,
        file_slot_plus1: endpoint.file_slot as u16 + 1,
        epoch: harness.io.local,
        global: harness.io.global,
        fault: 0,
    };
    let domain = harness.capture.router.domain();
    let image = harness.io.current_image;
    for token in 0..rows {
        let route = harness.capture.router.route(CallFacts {
            token: 0x5000_0000 + token,
            domain,
            image,
            entry: stamp,
            ret: stamp,
            ip: EntryIp::new(0x7000_0000 + endpoint.offset),
            attached_offset: Some(endpoint.offset),
        });
        assert_eq!(route, Route::Pending, "the call waits for a scan");
    }
}

/// The cadence observation pays for its joins' range and partition
/// work, not only for the rows: with genuine pending calls whose range
/// sits behind more than a stride of others, no pass compares more
/// than its credits buy, an underpaid accept yields with its stage
/// kept, and a later pass with enough credit resolves every call.
#[test]
fn joint_take_refresh_cadence_pays_the_join_range_work_first() {
    let (mut harness, _, _) = raced_refresh_witness();
    harness.io.scan_ranges = Some(padded_ranges(69));
    harness.io.global = 2;
    seed_pending_joins(&mut harness, 64);
    assert_eq!(harness.capture.router.pending_len(), 64);
    let joined = harness.capture.router.counters().joined;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut observations = Vec::new();
    for pass in 0..8 {
        let before = harness.capture.router.join_units_for_test();
        let mut budget = 64;
        let report =
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
        let spent = 64 - budget;
        let units = harness.capture.router.join_units_for_test() - before;
        assert!(
            units <= 64 * spent,
            "pass {pass}: {units} join units on {spent} credit"
        );
        observations.extend(report.observations);
    }
    assert!(
        observations.is_empty(),
        "a 64-credit pass never buys this join"
    );
    assert_eq!(harness.capture.router.pending_len(), 64, "every call waits");
    assert!(harness.capture.has_queued_take_refresh(), "the key is held");
    assert_eq!(harness.io.attempts.len(), 1, "the held scan is not re-run");
    let before = harness.capture.router.join_units_for_test();
    let mut budget = 1024;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    let spent = 1024 - budget;
    let units = harness.capture.router.join_units_for_test() - before;
    assert!(units <= 64 * spent, "{units} join units on {spent} credit");
    assert_eq!(report.observations, vec![ObserveOutcome::New]);
    assert_eq!(harness.capture.router.pending_len(), 0);
    assert_eq!(
        harness.capture.router.counters().joined - joined,
        64,
        "every pending call joins exactly once"
    );
}

/// A join too large for any cadence pass is left to the tick, which
/// re-observes every queued interest: the cadence commits nothing,
/// compares nothing, counts the deferral and keeps the interest
/// queued, then idles until the tick has run.
#[test]
fn joint_take_refresh_cadence_hands_an_oversized_join_to_the_tick() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let key = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    harness.io.scan_ranges = Some(padded_ranges(69));
    harness.io.global = 2;
    seed_pending_joins(
        &mut harness,
        crate::discovery::instances::MAX_PENDING as u64,
    );
    let deadline = harness.io.now() + Duration::from_secs(10);
    let before = harness.capture.router.join_units_for_test();
    let mut observations = Vec::new();
    for _ in 0..4 {
        let mut budget = 4096;
        observations.extend(
            harness
                .capture
                .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline)
                .observations,
        );
    }
    assert!(observations.is_empty(), "the cadence commits nothing");
    assert_eq!(
        harness.capture.router.join_units_for_test(),
        before,
        "nor compares anything"
    );
    assert_eq!(harness.capture.take_refresh_counts().deferred, 1);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "the interest waits for the tick"
    );
    let leaves = cadence_leaves(&harness.io);
    let mut budget = 4096;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(cadence_leaves(&harness.io), leaves, "idle until the tick");
    // A receiving tick whose scan quota is spent keeps the handoff.
    let scans = harness.capture.limits.scans;
    harness.capture.limits.scans = 0;
    harness.capture.tick_with(&mut harness.io).unwrap();
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(key.0, key.1, key.2),
        "a saturated tick never loses the handed-off interest"
    );
    harness.capture.limits.scans = scans;
}

/// A descriptor readback stride starts no lookup after the service
/// window closes, even mid-stride, and the next pass resumes at the
/// first unread entry instead of re-reading the table.
#[test]
fn joint_take_refresh_cadence_starts_no_lookup_after_the_window() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.readback_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.readback_entries.get(),
        1,
        "no lookup starts after the window"
    );
    assert!(harness.io.attempts.is_empty(), "no scan after it");
    assert!(harness.capture.has_queued_take_refresh(), "the key waits");
    harness.io.readback_advance = Duration::ZERO;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness.io.spy.readback_entries.get(),
        p11scope_ebpf_common::MAX_DESCRIPTORS as usize,
        "the readback resumed at the first unread entry"
    );
    assert_eq!(harness.capture.take_refresh_counts().restarts, 0);
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the resumed refresh recovers the take");
}

/// The cadence health read is several native operations (a continuity
/// audit): each one is paid and window-checked on its own, so none
/// starts after the window closes, and the next pass resumes the read.
#[test]
fn joint_take_refresh_cadence_starts_no_health_op_after_the_window() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.health_ops = 7;
    harness.io.health_advance = Duration::from_millis(2);
    let deadline = harness.io.now() + Duration::from_millis(1);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        harness.io.spy.health.get(),
        1,
        "no health operation starts after the window"
    );
    assert_eq!(harness.io.spy.custody.get(), 0);
    assert!(harness.io.attempts.is_empty());
    harness.io.health_advance = Duration::ZERO;
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    assert_eq!(
        harness.io.spy.health.get(),
        14,
        "the pre- and post-scan reads each ran once, resumed not restarted"
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the resumed refresh recovers the take");
}

/// A refresh request refused at ingress (a full queue or a contended
/// lock) is a counted gap; a renewal of a queued key at capacity is
/// not refused.
#[test]
fn joint_take_refresh_cadence_counts_requests_refused_at_ingress() {
    let (mut harness, witness, _) = raced_refresh_witness();
    let receipt = &witness.candidate.receipt;
    let pid = receipt.pin.pid();
    let capture = &harness.capture;
    let dropped = capture.take_refresh_counts().dropped;
    let max = crate::discovery::instances::MAX_PENDING;
    let request = |cookie: u64| {
        capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 0,
            },
            0,
            0,
            pid,
        );
    };
    // Re-arm the per-pass creation budget while filling: the cap (not
    // the budget) is what this test pins.
    for (i, cookie) in (0..(max - capture.refresh_interest_count_for_test()) as u64).enumerate() {
        if i % crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM == 0 {
            capture.begin_refresh_interest_pass();
        }
        request(10_000 + cookie);
    }
    assert_eq!(capture.refresh_interest_count_for_test(), max);
    request(10_000);
    assert_eq!(
        capture.take_refresh_counts().dropped,
        dropped,
        "a renewal at capacity is kept"
    );
    request(10_000 + max as u64);
    assert_eq!(
        capture.take_refresh_counts().dropped,
        dropped + 1,
        "a request past the cap is a counted gap"
    );
    {
        let _held = capture.refresh.refresh_interests.lock().unwrap();
        request(10_000);
    }
    assert_eq!(
        capture.take_refresh_counts().dropped,
        dropped + 2,
        "a contended request is a counted gap"
    );
    // Both ingress refusals (past-cap and contended) also feed the
    // typed pending side: the terminal stop discloses exactly the two
    // refusals as shed, plus the queued max as stale.
    let report = harness.capture.stop();
    assert_eq!(
        report.take_refresh_shed, 2,
        "ingress refusals disclose typed through stop"
    );
    assert_eq!(
        report.take_refresh_stale, max as u32,
        "queued interests disclose as stale through stop"
    );
}

/// A post-scan health read that moved discards the paid scan: nothing
/// is observed, the deferral is counted, the interest is requeued, and
/// the cadence does no further I/O before the tick's audit.
#[test]
fn joint_take_refresh_cadence_defers_a_moved_post_scan_audit() {
    let (mut harness, _, _) = raced_refresh_witness();
    let steady = harness.io.last_health;
    harness.io.health.push_back(Ok(steady));
    harness.io.health.push_back(Ok(Health {
        fault: steady.fault + 1,
        sticky: 0,
    }));
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.io.attempts.len(), 1, "the scan ran");
    assert_eq!(harness.io.spy.health.get(), 2);
    assert!(report.observations.is_empty() && report.current.is_empty());
    assert!(report.outcomes.is_empty());
    assert_eq!(harness.capture.take_refresh_counts().deferred, 1);
    assert!(harness.capture.has_queued_take_refresh(), "requeued");
    let leaves = cadence_leaves(&harness.io);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(cadence_leaves(&harness.io), leaves, "idle until the tick");
}

/// A deferred cadence resumes only after the tick's audit has applied
/// the health it deferred: before, a pass does no I/O; after, the key
/// re-observes and the take validates.
#[test]
fn joint_take_refresh_cadence_resumes_after_the_tick_audit() {
    let (mut harness, witness, mut rows) = raced_refresh_witness();
    harness.io.health.push_back(Err(scripted_health_error()));
    let deadline = harness.io.now() + Duration::from_secs(10);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(harness.capture.take_refresh_counts().deferred, 1);
    let leaves = cadence_leaves(&harness.io);
    let mut budget = 64;
    harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        cadence_leaves(&harness.io),
        leaves,
        "blocked before the audit"
    );
    let mut report = TickReport::default();
    assert!(
        harness.capture.audit(&mut harness.io, &mut report),
        "the tick audit applies the steady health"
    );
    assert_eq!(
        drain_cadence(&mut harness, 64),
        vec![ObserveOutcome::Continued]
    );
    witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect("the resumed refresh recovers the take");
}

/// A retained take refuses live ahead of an untainted scan: the
/// advance is too new for any observation, so the take races
/// (and queues its refresh) instead of trusting unscanned truth.
#[test]
fn joint_retained_take_refuses_live_ahead_of_untainted_scan() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(receipt.domain, receipt.image, file),
        Some((false, false)),
        "the mint observation is untainted"
    );
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(NativeDomainId::mint(), receipt.image, file),
        None,
        "a foreign domain has no standing"
    );
    harness.io.global = 1;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead of an untainted scan races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the first advance queues its refresh"
    );
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}

/// A retained take refuses live with a moved local word even past
/// a tainted scan and an advanced global: a local move means this
/// process remapped, so the take races for the refresh scan to
/// prove it.
#[test]
fn joint_retained_take_refuses_live_with_moved_local() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.global = 2;
    harness.io.local = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("a moved local word races the take");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
}
