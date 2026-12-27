
/// A retained take ahead of a recorded absence is stale at once: the
/// module was unmapped and its mappings moved, so the next observation
/// mints. No refresh is asked for, and the witness stays stale after it.
#[test]
fn joint_retained_take_refuses_live_ahead_with_recorded_absence() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    let slot = receipt.attachment_slot;
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(domain, image, file),
        Some((true, false)),
        "the continuation taints the scan"
    );
    harness.capture.router.note_proven_absence(image, file);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead across a recorded absence is stale");
    assert_eq!(
        refusal,
        crate::attach::BirthObservationRefusal::WitnessStale
    );
    assert!(
        !harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "no look can bring the load back"
    );
    harness
        .capture
        .request_partition_refresh(image, file, slot, receipt.pin.pid());
    assert_eq!(harness.capture.take_drift_tolerated(), 0);
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::New],
        "the refresh mints past the absence"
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

/// A retained take refuses live ahead across a proven storage_null
/// move: the counter proves an unattributed hook event between the
/// tainted scan and live, so the take races and the refresh mints.
#[test]
fn joint_retained_take_refuses_live_ahead_with_moved_storage_null() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    harness.io.storage_null = Some(5);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    assert_eq!(
        harness
            .capture
            .router
            .partition_back_taint(domain, image, file),
        Some((true, false)),
        "the continuation taints the scan"
    );
    harness.io.storage_null = Some(6);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead across a storage move races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::New],
        "the refresh mints past the storage move"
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

/// A retained take refuses live ahead when the mapping changed
/// under the advance: the take carries no ranges, so it cannot
/// rule out a remap and races for the refresh scan to prove it.
#[test]
fn joint_retained_take_refuses_live_ahead_with_changed_ranges() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
    harness.io.global = 1;
    harness.push_create(2);
    let mut raw = harness.collect();
    let (report, _) = harness.route(&mut raw);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    harness.io.scan_ranges = Some(vec![MapRange::new(0x8000_0000, 0x8000_6000, 0, true)]);
    harness.io.global = 2;
    let refusal = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .expect_err("live ahead across a remap races");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::New],
        "the refresh mints past the remap"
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

/// Healthy global churn still recovers through refresh: the
/// pre-scan take races (live ahead of the tainted scan), the
/// sweep re-proves the same instance, and the retried take
/// validates against current truth.
#[test]
fn joint_retained_take_refresh_recovers_healthy_global_churn() {
    let (mut harness, witness, mut rows) = birth_sealed_witness();
    let receipt = &witness.candidate.receipt;
    let old_ids = receipt.ids.clone();
    let (cookie, exec, file) = (
        receipt.image.task_cookie,
        receipt.image.exec_id,
        receipt.endpoint.file_slot,
    );
    let (domain, image) = (receipt.domain, receipt.image);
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
        .expect_err("live ahead of the scan races for refresh");
    assert_eq!(refusal, crate::attach::BirthObservationRefusal::EpochDrift);
    assert!(
        harness
            .capture
            .has_refresh_interest_for_test(cookie, exec, file),
        "the raced take queues its refresh"
    );
    let mut budget = 64;
    let deadline = harness.io.now() + Duration::from_secs(10);
    let report = harness
        .capture
        .sweep_take_refresh_with(&mut harness.io, &mut budget, deadline);
    assert_eq!(
        report.observations,
        vec![ObserveOutcome::Continued],
        "the refresh re-proves the same instance"
    );
    let new_ids = harness
        .capture
        .router
        .current_instances(domain, image, file);
    assert_eq!(old_ids, new_ids, "healthy churn keeps the same ID");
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

#[test]
fn joint_absence_birth_requires_prior_negative_and_quiet_sighting() {
    actual_absence_birth_fixture();
}

#[test]
fn joint_native_freshness_alone_cannot_authorize_absence_birth() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, proof) = harness.ingest(quiet, &admitted);
    let cut = harness
        .adapter
        .resolve_birth_cut(
            &harness.drain.consumption_cut().unwrap(),
            &harness.producers,
        )
        .unwrap();
    assert!(
        harness
            .adapter
            .quiet_sighting_at(harness.io.current_image, &cut)
    );
    // This already-present provider has no committed absence or later
    // appearance. The native probe can return freshness evidence only.
    // Generation 0: the task predates the closure.
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "0", "0", "1"], 0);
    let mut rows = NativeBirthRows { row, control };
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::AbsenceAppearance,
    )
    .expect("honest native freshness is available without birth authority");
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
    harness
        .capture
        .validate_birth_candidate(&mut harness.io, &candidate, false)
        .unwrap();
    let birth = harness.capture.finish_birth(
        candidate,
        None,
        &admitted,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &proof,
        &harness.adapter,
        &mut rows,
    );
    // DEMO-4 contract change: freshness still cannot authorize an
    // absence (or exec) birth — the already-present provider instead
    // births as attach-observed, which claims nothing before its
    // cut. (Previously this refused MarkerNotReady and the feed
    // stayed S1Only for the whole capture.)
    let birth = birth.expect("attach-observed birth for the already-present provider");
    assert_eq!(
        birth.receipt().birth(),
        BirthKind::AttachObserved,
        "native freshness and a quiet stream cut authorize no absence or exec claim"
    );
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    // The quiet call re-arms a Continued candidate, but freshness
    // still cannot authorize an absence birth: it finishes only as
    // attach-observed, which claims nothing (no prior negative, no
    // absence).
    let renewed = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .expect("the quiet call re-arms a Continued candidate");
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let rebirth = harness
        .capture
        .finish_birth(
            renewed,
            None,
            &admitted,
            harness.fixture.binding_for_collected(harness.caller),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        )
        .expect("the quiet rebirth finishes attach-observed");
    assert_eq!(
        rebirth.receipt().birth(),
        crate::semantics_objects::journal::BirthKind::AttachObserved,
        "an already-present quiet provider cannot renew actual H0 novelty"
    );
    quiet.classify_ordinary(&admitted).unwrap();
    harness.ingest(quiet, &admitted);
}

/// DEMO-4 late attach at the H0 seam: the same already-present
/// provider whose exec-marker birth refuses above (unpublished
/// marker, no committed absence) births as attach-observed from
/// its first New candidate — the witness proves custody, image
/// and cut under the live closure, and claims nothing before the
/// cut. ExecMarker observation itself still refuses closed (the
/// twins around this test pin that).
#[test]
fn joint_attach_birth_for_already_present_provider() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    // Generation 0: the exec hook never stamped this task — it
    // predates the closure (the already-running browser).
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "0", "0", "1"], 0);
    let mut rows = NativeBirthRows { row, control };
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
    harness
        .capture
        .validate_birth_candidate(&mut harness.io, &candidate, false)
        .unwrap();
    let witness = harness
        .capture
        .finish_birth(
            candidate,
            None,
            &admitted,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        )
        .expect("an already-present provider births as attach-observed");
    assert_eq!(
        witness.receipt().birth(),
        crate::semantics_objects::journal::BirthKind::AttachObserved
    );
}

/// Shed-then-bind (browser-bootstrap): a fresh exec whose READY marker
/// is stamped under the sealed closure, but whose pre-bind calls were
/// already sighted below the birth cut. Exec novelty breaks, yet the
/// birth succeeds as attach-observed at the same cut — pre-cut history
/// stays first-observed / not attributed — instead of refusing and
/// leaving the feed S1Only forever. Only lifted images fall back: the
/// same shape without the shed-taint lift still refuses.
#[test]
fn joint_shed_then_bind_birth_falls_back_to_attach_observed() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    for lifted in [true, false] {
        let mut harness = JointBirthHarness::new();
        let image = harness.io.current_image;
        if lifted {
            // Model the finalizer's shed-taint-then-lift: tainted on its
            // pre-bind sheds (no key yet, so the refusal lands), lifted
            // when it binds. Ingest below then sights normally.
            harness
                .adapter
                .refuse_other_caller_image((image.task_cookie, image.exec_id));
            harness
                .adapter
                .untaint_shed_image((image.task_cookie, image.exec_id));
            assert!(
                harness
                    .adapter
                    .shed_taint_lifted((image.task_cookie, image.exec_id)),
                "the lift is recorded for the fallback"
            );
        }
        // Quantum 1: the new image's first calls ingest (sighted) before
        // any birth is offered — the shed-then-bind shape. No birth yet.
        harness.push_create(1);
        let mut first = harness.collect();
        let (_first_report, first_admitted) = harness.route(&mut first);
        harness.ingest(first, &first_admitted);
        // The image binds between quanta: its next observation mints an
        // admitted-first birth above the sighted history.
        let (_, endpoint) = harness.fixture.endpoint_for("C_CreateObject");
        harness
            .capture
            .router
            .mark_admitted(image, endpoint.file_slot);
        harness.push_create(2);
        let mut second = harness.collect();
        let (mut report, admitted) = harness.route(&mut second);
        assert!(
            report.observations.contains(&ObserveOutcome::AdmittedFirst),
            "the bound image mints its admitted-first birth: {:?}",
            report.observations
        );
        let (_, proof) = harness.ingest(second, &admitted);
        let publisher = NativePublisher::build();
        let sealed = harness.fixture.attachment().generation();
        let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
        let mut rows = NativeBirthRows { row, control };
        let candidate = report
            .take_current()
            .pop()
            .unwrap()
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("admitted-first birth candidate"));
        harness
            .capture
            .validate_birth_candidate(&mut harness.io, &candidate, false)
            .unwrap();
        let birth = harness.capture.finish_birth(
            candidate,
            None,
            &admitted,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        );
        if lifted {
            let witness =
                birth.expect("a novelty-broken fresh exec still births as attach-observed");
            assert_eq!(
                witness.receipt().birth(),
                crate::semantics_objects::journal::BirthKind::AttachObserved,
                "pre-cut sheds stay unattributed; later history tracks"
            );
        } else {
            assert!(
                matches!(
                    birth,
                    Err(crate::attach::BirthObservationRefusal::AbsenceHistory)
                ),
                "without the lift the novelty break still refuses"
            );
        }
    }
}

/// v0.7.0 issue 1 (observe level): a task stamped under this closure
/// whose marker word is DIRTY (a watched call was refused or lost, so
/// the scope-gap root dirtied it) can never exec-birth — DIRTY sticks
/// for the task's life — but it births as attach-observed, which
/// claims nothing before the cut and counts the lost prefix as
/// not-attributed. The DIRTY word passes through into the evidence
/// (later seals re-check it against the same rule).
#[test]
fn joint_retained_attach_birth_accepts_dirty_marker() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "1"], sealed);
    assert_eq!(
        row.journal_bootstrap,
        p11scope_ebpf_common::journal_marker::MARKER_DIRTY,
        "the publisher dumped a genuinely dirtied row"
    );
    let mut rows = NativeBirthRows { row, control };
    let evidence = crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::AttachObserved,
    )
    .expect("a DIRTY row births as attach-observed");
    assert_eq!(
        evidence.marker_word(),
        p11scope_ebpf_common::journal_marker::MARKER_DIRTY,
        "the DIRTY word passes through for the seal re-check"
    );
}

/// v0.7.0 issue 1 (finish level): the same DIRTY-stamped task at the
/// H0 seam — its exec-marker birth refuses MarkerNotReady, but the
/// stronger exec/absence proof can never land later (DIRTY sticks for
/// life and absence needs an unpublished marker), so the birth falls
/// back to attach-observed instead of staying S1Only forever.
#[test]
fn joint_dirty_marker_exec_birth_falls_back_to_attach_observed() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (mut report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let sealed = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0", "1"], sealed);
    let mut rows = NativeBirthRows { row, control };
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
    harness
        .capture
        .validate_birth_candidate(&mut harness.io, &candidate, false)
        .unwrap();
    let witness = harness
        .capture
        .finish_birth(
            candidate,
            None,
            &admitted,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut rows,
        )
        .expect("a DIRTY-stamped task births as attach-observed");
    assert_eq!(
        witness.receipt().birth(),
        crate::semantics_objects::journal::BirthKind::AttachObserved
    );
}

/// v0.7.0 issue 1 (negative controls): the DIRTY fallback changes
/// nothing else — a READY word naming another exec, a corrupt word,
/// and a DIRTY row stamped past the closure still keep the closed
/// exec refusal (a later candidate may still land the stronger proof,
/// or native truth is from the future).
#[test]
fn joint_stamped_but_unready_rows_keep_closed_exec_refusal() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let publisher = NativePublisher::build();
    // READY naming another exec, corrupt words, and DIRTY stamped
    // past the closure: none of these falls back.
    let cases: Vec<(Vec<String>, u64, &str)> = vec![
        (vec!["9".into(), "0".into()], 0, "READY naming another exec"),
        (vec!["0".into(), "0".into()], 0, "corrupt word"),
        (
            vec!["0".into(), "0".into(), "1".into()],
            1,
            "DIRTY past the closure",
        ),
    ];
    for (args, gen_bump, what) in cases {
        let mut harness = JointBirthHarness::new();
        harness.push_ordinary(ImageIdentity::default());
        let mut quiet = harness.collect();
        let (mut report, admitted) = harness.route(&mut quiet);
        quiet.classify_ordinary(&admitted).unwrap();
        let (_, proof) = harness.ingest(quiet, &admitted);
        let sealed = harness.fixture.attachment().generation();
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (mut row, control, _) = publisher.publish_stamped(&arg_refs, sealed + gen_bump);
        if what == "corrupt word" {
            row.journal_bootstrap = 3;
        }
        let mut rows = NativeBirthRows { row, control };
        let candidate = report
            .take_current()
            .pop()
            .unwrap()
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("actual first H0 New candidate"));
        harness
            .capture
            .validate_birth_candidate(&mut harness.io, &candidate, false)
            .unwrap();
        assert!(
            matches!(
                harness.capture.finish_birth(
                    candidate,
                    None,
                    &admitted,
                    harness.fixture.binding(),
                    harness.fixture.attachment(),
                    &proof,
                    &harness.adapter,
                    &mut rows,
                ),
                Err(crate::attach::BirthObservationRefusal::MarkerNotReady)
                    | Err(crate::attach::BirthObservationRefusal::GenerationMismatch)
            ),
            "{what}: the closed exec refusal stands"
        );
    }
}

#[test]
fn joint_exec_marker_birth_without_publication_refuses_closed() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    // Live marker state: no BPF root publishes (contract-pinned
    // inactive until slice B authorizes the transactions), so the
    // bootstrap word reads Unpublished and the observed-call birth
    // refuses closed. The machine S1-discloses this refusal; slice B
    // flips this pin to a witness assertion (live R16 cells are its
    // acceptance).
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    assert!(
        matches!(
            crate::attach::observe_retained_birth(
                &mut rows,
                harness.fixture.binding(),
                harness.fixture.attachment(),
                &binding,
                BirthKind::ExecMarker,
            ),
            Err(crate::attach::BirthObservationRefusal::MarkerNotReady)
        ),
        "an unpublished bootstrap marker cannot authorize an observed-call birth"
    );
}

#[test]
fn joint_refused_exec_marker_row_stays_unready_and_stage1_continues() {
    // 6.05 step 1(c), marker half: a collection-window EXEC the ticket
    // path refused leaves the marker row un-READY-able — every
    // un-READY native row state (unpublished, DIRTY, READY naming
    // another exec) refuses the ExecMarker birth with MarkerNotReady —
    // while the ordinary S1 stream still classifies Continued. The
    // exec half of this twin lives in the inventory_coordinator tests
    // (a_refused_collection_exec_leaves_no_birth_path_and_keeps_stage1_useful):
    // the refused EXEC mints nothing.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    // Every dumped row comes from the real marker leaves; only the argv
    // parameters are injected.
    for (args, what) in [
        (["0", "0", "0", "0", "1"], "unpublished"),
        (["0", "0", "1", "0", "1"], "DIRTY"),
        (["9", "0", "0", "9", "0"], "READY naming another exec"),
    ] {
        let (row, control, _) = publisher.publish(&args);
        let mut rows = NativeBirthRows { row, control };
        assert!(
            matches!(
                crate::attach::observe_retained_birth(
                    &mut rows,
                    harness.fixture.binding(),
                    harness.fixture.attachment(),
                    &binding,
                    BirthKind::ExecMarker,
                ),
                Err(crate::attach::BirthObservationRefusal::MarkerNotReady)
            ),
            "{what}: a refused EXEC leaves no READY-able marker row"
        );
    }
    // The same unpublished row still issues absence freshness: the
    // refusal above is the row state, not a dead harness.
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::AbsenceAppearance,
    )
    .expect("the unpublished row issues absence freshness");
    // S1 intact: the next ordinary observation still continues.
    harness.push_ordinary(ImageIdentity::default());
    let mut next = harness.collect();
    let (report, admitted) = harness.route(&mut next);
    assert_eq!(report.observations, vec![ObserveOutcome::Continued]);
    next.classify_ordinary(&admitted).unwrap();
    harness.ingest(next, &admitted);
}

/// 6.05 step 2 failure-injecting birth-row reader: a missing side reads
/// back unreadable (map error, absent row). Only the ERROR is injected;
/// a present side carries real published bytes.
struct UnreadableSideRows {
    row: Option<p11scope_ebpf_common::InstanceRecord>,
    control: Option<p11scope_ebpf_common::JournalAdmissionControl>,
}
impl crate::attach::BirthRowReader for UnreadableSideRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        self.row.ok_or(crate::attach::BirthRowError::Unreadable)
    }
    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        self.control.ok_or(crate::attach::BirthRowError::Unreadable)
    }
}

#[test]
fn joint_retained_exec_birth_wrong_era_refuses_and_correct_era_mints() {
    // 6.05 step 2 mint gate (wrong era): a READY marker stamped under
    // another closure refuses the retained ExecMarker birth with
    // GenerationMismatch; the same READY row stamped under the sealed
    // closure mints. Every row comes from the real marker leaves; only
    // the argv parameters (exec, admits, stamp) are injected.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let wrong = sealed.wrapping_add(1);
    assert_ne!(wrong, sealed, "the wrong era differs");
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], wrong);
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::GenerationMismatch),
        "READY under another closure cannot mint this closure's birth"
    );
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("the same READY row stamped under the sealed closure mints");
}
