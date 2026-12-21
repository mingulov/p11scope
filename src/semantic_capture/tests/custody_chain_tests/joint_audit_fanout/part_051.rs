
/// A per-call (effect-free) abandonment on the production frame: the
/// disposal's loss gap is owned by an original replay step bound to the
/// abandoned call, the exact staged head of that call reaches a terminal
/// disposition, the frame completes with no stranded head or ledger charge,
/// the key is not refused and a later healthy call on the key still replays.
#[test]
fn joint_neutral_abandonment_loss_reaches_terminal_on_frame() {
    for converted in [false, true] {
        let (mut fixture, mut frame, proof) = stage_neutral_abandonment(converted, 0);
        fixture.seal_replay_head(&mut frame, &BirthFault);
        let seal = frame.active_seal_for_test().unwrap();
        let lost: Vec<_> = seal
            .effects
            .effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| {
                matches!(
                    effect,
                    ObjectEffect::Gap {
                        reason: ObjectGap::OutcomeLost
                    }
                )
            })
            .map(|(index, _)| index)
            .collect();
        assert_eq!(lost.len(), 1, "exactly one per-call loss gap");
        let owner = seal
            .prefix
            .replay_steps()
            .iter()
            .find(|step| step.effect_range().contains(&lost[0]))
            .expect("an original replay step owns the per-call loss effect");
        assert_eq!(
            owner.phase(),
            crate::semantics_objects::journal::SealReplayPhase::CallLoss
        );
        let call = seal
            .prefix
            .call_for_step(owner)
            .expect("the loss step names its abandoned call");
        assert_eq!(call.function, function_id("C_SignUpdate"));
        assert!(call.abandoned && call.end_cut.is_none());
        assert_original_replay_partition(seal);
        fixture.finish_bounded_batch(frame, false);
        assert!(
            !fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .proof_refused_for_test(proof),
            "a per-call loss never refuses the whole key"
        );
        assert!(
            fixture.feeds().iter().all(|feed| feed.staged == 0),
            "no stranded staged head"
        );
        // A later healthy call on the same key still seals and replays.
        let (target, pid) = fixture.replay_target();
        let reduced = |fixture: &CanonicalFanoutScene| {
            fixture
                .feeds()
                .iter()
                .find(|feed| feed.id == target.id())
                .unwrap()
                .reduced
        };
        let before = reduced(&fixture);
        fixture.scene.push(pid, 0, "C_SignInit", 4);
        let mut frame = fixture.audited(1, 1, &BirthFault);
        assert!(frame.failure_for_test().is_none());
        fixture.seal_replay_head(&mut frame, &BirthFault);
        fixture.finish_bounded_batch(frame, false);
        assert_eq!(reduced(&fixture), before + 1, "converted={converted}");
    }
}

/// The matched negative twin: the same effect-free abandonment whose
/// admitted ordinary return already proved a lifecycle negative
/// (invalid session, invalid handle, unseen finalization) is not neutral.
/// Its disposal would erase that corroborated evidence, so the key fails
/// closed instead of continuing past it.
#[test]
fn joint_abandoned_read_with_corroborated_negative_keeps_key_refusal() {
    use pkcs11_types::CkRv;
    for rv in [
        CkRv::SESSION_HANDLE_INVALID.0,
        CkRv::KEY_HANDLE_INVALID.0,
        CkRv::CRYPTOKI_NOT_INITIALIZED.0,
    ] {
        for converted in [false, true] {
            let (mut fixture, mut frame, proof) = stage_neutral_abandonment(converted, rv);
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
            let _ = frame.seal_next(&mut ports, &mut births, &BirthFault);
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .proof_refused_for_test(proof),
                "rv={rv:#x} converted={converted}: a corroborated negative is not neutral"
            );
        }
    }
}

/// Model rows retired so far (test-only counter on the canonical model).
fn retired_rows(fixture: &CanonicalFanoutScene) -> usize {
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .test_retire_units()
}

/// Serve one frame as the coordinator does (each poll one credit shared
/// by seal and delivery) until it completes, asserting no poll retires
/// more model rows than its credit. Returns the poll count.
fn drive_frame_counting_rows(
    fixture: &mut CanonicalFanoutScene,
    frame: &mut IngestedJointQuantum,
    fault: &impl crate::semantics_objects::journal::FaultEpoch,
    credit: usize,
) -> usize {
    let h0 = fixture.scene.real.h0.clone();
    let mut polls = 0usize;
    while polls < 4_096 {
        polls += 1;
        let before = retired_rows(fixture);
        let progress = {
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
            let mut remaining = credit;
            frame
                .seal_next_bounded(&mut ports, &mut births, fault, &mut remaining)
                .unwrap();
            let mut diagnosis =
                crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
            frame
                .deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis)
                .unwrap()
        };
        let rows = retired_rows(fixture) - before;
        assert!(rows <= credit, "poll {polls} retired {rows} model rows");
        if matches!(
            progress,
            QuantumSealProgress::Complete | QuantumSealProgress::AwaitFutureInput
        ) {
            return polls;
        }
    }
    panic!("the bounded rejection always completes");
}

/// A collection audit void over a key holding 97 model rows (sessions,
/// views, call tickets), on the production frame: the audit decision
/// retires no more than one credit, every frame service poll (one
/// 64-unit credit shared by seal and delivery, as the coordinator runs it)
/// retires at most its credit, more than one poll is needed, and the
/// delivered failure still carries every row's retirement. A forward
/// move absorbs first to pin the baseline; the regressed re-audit
/// denies the absorb, then voids with the full credit bounds.
#[test]
fn joint_audit_void_rejection_never_exceeds_one_credit_per_poll() {
    const ROWS: usize = 97;
    const CREDIT: usize = 64;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
    let proof = target.bootstrap().proof();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .model_mut()
        .populate_domain_rows_for_test(target.bootstrap().domain(), ROWS);
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    let fault = FrameFault::clean();
    fault.epoch.set(1);
    let absorbed = fixture.audited(1, 1, &fault);
    assert!(
        absorbed.failure_for_test().is_none(),
        "the forward move absorbs; no failure is recorded"
    );
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(
        (
            diagnosis.audit_fault_absorbed_chain,
            diagnosis.audit_fault_absorbed_reread,
            diagnosis.void_audit
        ),
        (1, 0, 0),
        "the forward move absorbs as chain without voiding"
    );
    drop(absorbed);
    fault.epoch.set(0);
    fixture.scene.push(pid, 0, "C_SignInit", 3);
    let before = retired_rows(&fixture);
    let mut frame = fixture.audited(1, 1, &fault);
    let at_audit = retired_rows(&fixture) - before;
    assert!(
        at_audit <= CREDIT,
        "the audit decision retired {at_audit} model rows in one call"
    );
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
    let polls = drive_frame_counting_rows(&mut fixture, &mut frame, &fault, CREDIT);
    assert!(polls > 1, "{ROWS} model rows never retire under one credit");
    let failure = frame
        .failure_for_test()
        .expect("the frame carries the audit void");
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::FaultChanged
    );
    assert!(
        failure.affects_proof_for_test(&proof),
        "the all-key scope covers the key"
    );
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    let retired = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::Retired { .. }))
        .count();
    assert!(
        ended >= ROWS && retired >= ROWS,
        "every row's retirement rides the failure: ended={ended} retired={retired}"
    );
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame
        .finish_frame(&mut ports)
        .unwrap_or_else(|(_, reason)| panic!("the voided frame finishes: {reason:?}"));
}

/// A seal-time key doom (a read abandonment whose return proved a
/// lifecycle negative) over a key holding 97 model rows, on the
/// production frame: the refusal publishes at the seal, the key's model
/// rows retire through the frame's service credit, at most one credit
/// per poll, across more than one poll, and the key stays refused.
#[test]
fn joint_seal_time_doom_retires_rows_per_credit_on_frame() {
    use pkcs11_types::CkRv;
    const ROWS: usize = 97;
    const CREDIT: usize = 64;
    let (mut fixture, mut frame, proof) =
        stage_neutral_abandonment(false, CkRv::SESSION_HANDLE_INVALID.0);
    let domain = fixture.replay_target().0.bootstrap().domain();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .model_mut()
        .populate_domain_rows_for_test(domain, ROWS);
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
    // Seal service only: the synthetic rows are model-side, so this twin
    // stops once the doom's rows have retired (delivery would verify the
    // feed's own history, which the synthetic rows are not part of).
    let start = retired_rows(&fixture);
    let h0 = fixture.scene.real.h0.clone();
    let mut polls = 0usize;
    while retired_rows(&fixture) - start < ROWS {
        polls += 1;
        assert!(polls < 4_096, "the bounded doom always completes");
        let before = retired_rows(&fixture);
        {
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
            let mut remaining = CREDIT;
            frame
                .seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining)
                .unwrap();
        }
        let rows = retired_rows(&fixture) - before;
        assert!(rows <= CREDIT, "poll {polls} retired {rows} model rows");
    }
    assert!(polls > 1, "{ROWS} model rows never retire under one credit");
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof),
        "the doomed key stays refused"
    );
}

fn leaf_visits(fixture: &CanonicalFanoutScene) -> usize {
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .leaf_visits_for_test()
}

/// I3 on the frame, seal-time doom over many journal rows: the doomed
/// key's staged-row scan (97 extra retained rows on another image) and
/// its refused-begin rebuild run under the seal service budget, never
/// visiting more journal leaves in one poll than that poll's credit.
#[test]
fn joint_seal_time_doom_visits_journal_rows_per_credit_on_frame() {
    use pkcs11_types::CkRv;
    const CREDIT: usize = 64;
    let (mut fixture, mut frame, proof) =
        stage_neutral_abandonment(false, CkRv::SESSION_HANDLE_INVALID.0);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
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
    let h0 = fixture.scene.real.h0.clone();
    for poll in 0..16 {
        let before = leaf_visits(&fixture);
        let spent = {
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
            let mut remaining = CREDIT;
            frame
                .seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining)
                .unwrap();
            CREDIT - remaining
        };
        let visits = leaf_visits(&fixture) - before;
        assert!(
            visits <= spent,
            "poll {poll}: {visits} journal leaves visited under {spent} units"
        );
    }
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof),
        "the doomed key stays refused"
    );
}

/// I3 on the frame, S1-only ingest: a genuine S1Only caller's exact
/// originals refuse through the bulk negative while 97 unrelated
/// retained rows stand; building the frame visits at most one credit
/// of journal leaves, and the negative keeps its gap.
#[test]
fn joint_s1only_negative_visits_journal_rows_per_credit_on_frame() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let child_c = OwnedStoppedChild::new();
    let caller = fixture.scene.real.bind(
        child_c.id(),
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
        0,
    );
    for (sequence, name) in ["C_SignInit", "C_SignUpdate", "C_SignFinal"]
        .into_iter()
        .enumerate()
    {
        fixture
            .scene
            .push(child_c.id(), 0, name, sequence as u64 + 1);
    }
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(child_c.id(), caller, &[0]);
    fixture.scene.prepare_batch(batch, 3);
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let mut ingested = raw
        .ingest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original C raw: {reason:?}"));
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    while coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .is_some()
    {}
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
    let before = leaf_visits(&fixture);
    let frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    let visits = leaf_visits(&fixture) - before;
    assert!(
        visits <= 64,
        "building the S1-only negative visited {visits} journal leaves"
    );
    assert_eq!(
        frame.failure_for_test().unwrap().gap,
        crate::semantics_objects::journal::JournalGap::DomainTainted
    );
}

/// A deferred S1-only negative's exact scope, not its provisional
/// all-key bound, decides which consumers may seal: a disjoint S1-only
/// history (a prior Joint feed now S1-only) that the filled failure does
/// not name stays negative-only once the fill finishes, never entering
/// the positive seal path.
#[test]
fn joint_deferred_s1only_negative_keeps_disjoint_s1only_history_negative_only() {
    use crate::semantics_key_use::FeedMode;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let disjoint = fixture
        .feeds()
        .into_iter()
        .map(|feed| feed.id)
        .find(|id| {
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .feed_mode_for_test(*id)
                == Some(FeedMode::Joint)
        })
        .expect("a prior-sealed Joint feed");
    let child_c = OwnedStoppedChild::new();
    let caller = fixture.scene.real.bind(
        child_c.id(),
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
        0,
    );
    for (sequence, name) in ["C_SignInit", "C_SignUpdate", "C_SignFinal"]
        .into_iter()
        .enumerate()
    {
        fixture
            .scene
            .push(child_c.id(), 0, name, sequence as u64 + 1);
    }
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(child_c.id(), caller, &[0]);
    fixture.scene.prepare_batch(batch, 3);
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let mut ingested = raw
        .ingest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original C raw: {reason:?}"));
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    while coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .is_some()
    {}
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
    coordinator
        .registry_mut()
        .pose_feed_mode_for_test(disjoint, FeedMode::S1Only);
    // One inline unit: the S1-only negative defers to the frame, as a
    // large subject set does under the default credit.
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .bound_inline_credit_for_test(1);
    let mut frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    assert!(
        frame.awaits_fill_for_test(),
        "precondition: the S1-only negative is still filling"
    );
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
    assert!(
        frame
            .consumer_states_for_test()
            .iter()
            .any(|state| state.0 == disjoint),
        "precondition: the posed S1-only history is a consumer"
    );
    let consumers = frame.consumer_states_for_test().len();
    let probes_before = IngestedJointQuantum::reconcile_probes_for_test();
    let h0 = fixture.scene.real.h0.clone();
    let mut polls = 0usize;
    while frame.awaits_fill_for_test() {
        polls += 1;
        assert!(polls < 256, "the fill completes");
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
        let mut remaining = 64usize;
        frame
            .seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining)
            .unwrap();
    }
    let exact = frame.original_failures_for_test().any(|failure| {
        failure.affects_domain(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_history_targets()
                .find(|(target, _)| target.id() == disjoint)
                .expect("history target")
                .0
                .bootstrap()
                .domain(),
        )
    });
    assert!(
        !exact,
        "precondition: the filled negative does not name the disjoint history"
    );
    let state = frame
        .consumer_states_for_test()
        .into_iter()
        .find(|state| state.0 == disjoint)
        .expect("the disjoint consumer")
        .1;
    assert_eq!(
        state, "NegativeOnly",
        "a disjoint S1-only history never waits on a positive seal"
    );
    let probes = IngestedJointQuantum::reconcile_probes_for_test() - probes_before;
    assert!(
        (1..=consumers).contains(&probes),
        "the reconcile is one pass: {probes} membership lookups for {consumers} consumers"
    );
}

#[test]
fn joint_replay_steps_keep_prior_terminal_after_conversion_loss() {
    with_genuine_prior_terminal(false, false, |_, _, _, _, _| false);
}

#[test]
fn joint_replay_step_capacity_refusal_preserves_original() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (_, pid) = fixture.replay_target();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(1, 1, &fault);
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
    let (legacy, retained, temporary) = {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.replay_reservation_for_test(&ports).unwrap()
    };
    assert!(retained > 0 && temporary > 0);
    let available = legacy
        .checked_add(retained)
        .unwrap()
        .checked_add(temporary)
        .unwrap()
        .checked_sub(1)
        .unwrap();
    let coordinator = &fixture.scene.real.scene.coordinator;
    let claims = coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    let starts = coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    let model = coordinator.joint_capture().model().project();
    let cursor = (frame.identity(), frame.frontier());
    let feeds = fixture.feeds();
    let snapshot = coordinator.registry().semantic_resource_snapshot();
    let hold = coordinator
        .registry()
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes - available)
        .unwrap();
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let reads = fault.reads.get();
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert!(
            matches!(
                frame.seal_next(&mut ports, &mut births, &fault),
                Err(RawQuantumRefusal::Resource(_))
            ),
            "the old result charge alone cannot pay for steps and the temporary locator"
        );
    }
    assert_eq!(fault.reads.get(), reads);
    assert!(births.seen.is_empty());
    drop(births);
    assert_eq!(fixture.feeds(), feeds);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        claims
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test(),
        starts
    );
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert_eq!(coordinator.joint_capture().model().project(), model);
    assert!(frame.identity() == cursor.0);
    assert_eq!(frame.frontier(), cursor.1);
    assert_eq!(
        coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        snapshot.limit_bytes - available,
        "the whole failed preflight is refunded"
    );
    drop(hold);
    fixture.seal_replay_bound_head(&mut frame, &fault);
    assert_original_replay_partition(frame.active_seal_for_test().unwrap());
    assert_eq!(
        fixture.feeds(),
        feeds,
        "retry still does not publish or replay"
    );
}
