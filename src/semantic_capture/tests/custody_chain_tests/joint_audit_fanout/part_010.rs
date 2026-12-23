
/// The machine's scripted absence double runs the production
/// final-latch preflight before any drain, endpoint or proof read,
/// like the live acquisition entry: an ended capture refuses with
/// its exact latch even when the drain holds an unconsumed record or
/// the slot is unknown, busyness never outranks a latch, and a
/// healthy capture surfaces the original drain or attachment error.
/// Every refusal performs no proof-side operation (no absence read).
#[test]
fn joint_machine_double_acquire_preflights_final_latches_first() {
    use crate::semantics_objects::journal::tests::AttestationFixture;
    // The binding is never reached: every row refuses at the gate,
    // the drain or the endpoint read, before the proof or the commit.
    let probe = AttestationFixture::new_with_quiet_function(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let binding = probe.binding();
    let mut outcomes = Vec::new();
    // busy: 0 = idle, 1 = a queued scan job, 2 = an awaited record.
    // fault: 0 = a healthy drain and slot, 1 = an unconsumed drain
    // record, 2 = an unknown slot.
    for (busy, stopped, exhausted, image_failed, fault) in [
        (0, true, false, false, 0),
        (0, false, true, false, 0),
        (0, false, false, true, 0),
        (0, true, false, false, 1),
        (0, false, true, false, 1),
        (0, false, false, true, 1),
        (0, true, false, false, 2),
        (0, false, true, false, 2),
        (0, false, false, true, 2),
        (1, true, false, false, 1),
        (2, true, false, false, 1),
        (0, false, false, false, 1),
        (0, false, false, false, 2),
    ] {
        let mut fixture = MachineScene::with_initial_files(2, &[0], true);
        assert!(
            fixture
                .scene
                .drain
                .consumption_cut()
                .expect("a fresh scene drain takes a cut")
                .is_drained(),
            "precondition: the fresh drain is idle"
        );
        {
            let mut held = fixture.scene.real.h0.0.borrow_mut();
            held.capture.stop.stopped = stopped;
            held.capture.positions.exhausted = exhausted;
            held.capture.coverage.image_failed = image_failed;
            held.capture.work.jobs.clear();
            held.capture.work.awaiting.clear();
            // The gate only tests emptiness, never the queued content.
            if busy == 1 {
                let job = ScanJob {
                    image: held.io.script.current_image,
                    endpoint: Endpoint {
                        object: crate::discovery::identity::PinnedObjectId(0),
                        file_slot: 0,
                        offset: 0,
                    },
                    slot: 0,
                    pin: held.io.script.pin.clone(),
                    deadline: held.io.script.now,
                    birth_cut: None,
                };
                held.capture.work.jobs.push_back(job);
            }
            if busy == 2 {
                held.io.script.call(1, 0);
                let record = held
                    .io
                    .script
                    .records
                    .pop_front()
                    .expect("a scripted awaited record");
                held.capture.work.awaiting.insert(
                    7,
                    Awaiting {
                        record,
                        endpoint: None,
                        collected_origin: None,
                    },
                );
            }
        }
        if fault == 1 {
            fixture
                .scene
                .push(std::process::id(), 0, "C_GetSessionInfo", 1);
            assert!(
                !fixture
                    .scene
                    .drain
                    .consumption_cut()
                    .expect("the poisoned drain takes a cut")
                    .is_drained(),
                "the pushed record leaves the drain unconsumed"
            );
        }
        // Only the unknown slot is ever read (fault 2 refuses at the
        // endpoint read); every other row refuses at the gate or the
        // drain first.
        let slot = if fault == 2 { u32::MAX } else { 0 };
        let reads_before = fixture.native.absence_reads.len();
        let taken = {
            let MachineScene { scene, native, .. } = &mut fixture;
            let mut io = HeldMachineIo {
                drain: &mut scene.drain,
                h0: &scene.real.h0,
                producers: &scene.producers,
                attached: scene.attached.as_ref().unwrap(),
                native,
                finish: None,
                live_discovery: None,
                stage_probe: None,
            };
            let adapter = scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut();
            crate::inventory_semantics::JointMachineIo::acquire_absence(
                &mut io,
                &mut scene.real.lane,
                binding,
                slot,
                adapter,
            )
            .map(|_| ())
        };
        outcomes.push((
            (busy, stopped, exhausted, image_failed, fault),
            taken,
            fixture.native.absence_reads.len() - reads_before,
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            (
                (0, true, false, false, 0),
                Err(BirthObservationRefusal::Stopped),
                0
            ),
            (
                (0, false, true, false, 0),
                Err(BirthObservationRefusal::AuthorityExhausted),
                0
            ),
            (
                (0, false, false, true, 0),
                Err(BirthObservationRefusal::CoverageFailed),
                0
            ),
            (
                (0, true, false, false, 1),
                Err(BirthObservationRefusal::Stopped),
                0
            ),
            (
                (0, false, true, false, 1),
                Err(BirthObservationRefusal::AuthorityExhausted),
                0
            ),
            (
                (0, false, false, true, 1),
                Err(BirthObservationRefusal::CoverageFailed),
                0
            ),
            (
                (0, true, false, false, 2),
                Err(BirthObservationRefusal::Stopped),
                0
            ),
            (
                (0, false, true, false, 2),
                Err(BirthObservationRefusal::AuthorityExhausted),
                0
            ),
            (
                (0, false, false, true, 2),
                Err(BirthObservationRefusal::CoverageFailed),
                0
            ),
            (
                (1, true, false, false, 1),
                Err(BirthObservationRefusal::Stopped),
                0
            ),
            (
                (2, true, false, false, 1),
                Err(BirthObservationRefusal::Stopped),
                0
            ),
            (
                (0, false, false, false, 1),
                Err(BirthObservationRefusal::StreamCut),
                0
            ),
            (
                (0, false, false, false, 2),
                Err(BirthObservationRefusal::AttachmentMismatch),
                0
            ),
        ],
        "the double preflights the final latches before any drain, endpoint or proof read"
    );
}

/// The gated scripted double still acquires a healthy absence: the
/// fake proof executes and the machine retains the negative. The
/// capture is idle with clear latches (control for the preflight
/// matrix above).
#[test]
fn joint_machine_double_acquire_commits_healthy_absence() {
    let mut fixture = MachineScene::absence_scene(2);
    {
        let held = fixture.scene.real.h0.0.borrow();
        assert!(
            !held.capture.stop.stopped && !held.capture.positions.exhausted && !held.capture.coverage.image_failed,
            "precondition: the control capture is live"
        );
        assert!(
            held.capture.work.jobs.is_empty() && held.capture.work.awaiting.is_empty(),
            "precondition: the control capture is idle"
        );
    }
    fixture.wait_absence(1);
    assert!(
        fixture.pending_absence(1).is_some(),
        "the healthy absence commits through the gated double"
    );
    assert!(
        fixture
            .native
            .absence_reads
            .iter()
            .any(|(_, _, file)| *file == 1),
        "the fake proof executed for the committed file"
    );
}

#[test]
fn joint_machine_absence_rejects_late_busy_and_affecting_prefix() {
    // Reservation-source healthy twin: BUSY owns its queued bytes and position;
    // releasing unmasks that same item rather than retracting a producer slot.
    let bytes = vec![0x31, 0x22, 0x13];
    let mut source = ScriptedRecords::records([bytes.clone()], 1);
    source.block_front();
    let reserved = crate::events::BoundedRecordSource::positions(&source);
    let (_, allocations, allocated_bytes) = crate::test_alloc::count_allocs_during(|| {
        assert!(crate::events::RecordSource::next_record(&mut source).is_none());
        assert!(matches!(
            crate::events::BoundedRecordSource::bounded_record(&mut source, reserved.producer)
                .unwrap(),
            crate::events::BoundedRecord::Pending
        ));
    });
    assert_eq!((allocations, allocated_bytes), (0, 0));
    assert_eq!(
        crate::events::BoundedRecordSource::positions(&source).consumer,
        reserved.consumer
    );
    source.release_front();
    assert_eq!(
        crate::events::BoundedRecordSource::positions(&source).producer,
        reserved.producer
    );
    match crate::events::BoundedRecordSource::bounded_record(&mut source, reserved.producer)
        .unwrap()
    {
        crate::events::BoundedRecord::Item(item) => assert_eq!(&*item, bytes.as_slice()),
        _ => panic!("the same committed reservation must be read once"),
    }
    assert!(matches!(
        crate::events::BoundedRecordSource::bounded_record(&mut source, reserved.producer).unwrap(),
        crate::events::BoundedRecord::Reached
    ));

    for boundary in ["late", "busy", "affecting"] {
        let mut fixture = MachineScene::absence_scene(2);
        let before = fixture.scene.drain.consumption_cut().unwrap();
        if boundary == "late" {
            fixture.appear(1, 1);
        } else if boundary == "busy" {
            fixture.push_quiet();
            fixture.scene.drain.source_mut().block_front();
            let busy = fixture.scene.drain.consumption_cut().unwrap();
            assert!(!busy.is_drained());
            let queued = fixture.scene.drain.source_mut().remaining();
            for _ in 0..3 {
                fixture.service(1).unwrap();
                assert!(fixture.pending_absence(1).is_none());
                assert!(busy.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
                assert_eq!(fixture.scene.drain.source_mut().remaining(), queued);
            }
            fixture.scene.drain.source_mut().release_front();
            assert!(
                busy.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()),
                "unmasking cannot retreat the producer or advance the consumer"
            );
            fixture.published();
            assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
            fixture.wait_absence(1);
            fixture.appear(1, 2);
        } else {
            let (begin, _) = fixture
                .scene
                .encoded(std::process::id(), 0, "C_CreateObject", 2);
            fixture.scene.drain.source_mut().push_record(begin.to_vec());
            fixture.machine.begin_commit(false).unwrap();
            fixture.published();
            for _ in 0..4 {
                fixture.service(1).unwrap();
            }
            assert!(fixture.pending_absence(1).is_none());
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .retained_start_bytes_for_test((u64::from(std::process::id()), 2)),
                Some(begin)
            );
            fixture.appear(1, 2);
        }
        fixture
            .scene
            .push(std::process::id(), 1, "C_CreateObject", 3);
        fixture.published();
        assert_eq!(fixture.ready_birth(1).is_some(), boundary == "busy");
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feeds(),
            1 + usize::from(boundary == "busy")
        );
        if boundary == "late" {
            assert!(!before.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        }
    }
}

#[test]
fn joint_machine_absence_selects_exact_subject_with_mixed_ready_and_pending() {
    let mut fixture = MachineScene::absence_scene(3);
    fixture.wait_absence(1);
    fixture.wait_absence(2);
    let foreign_capture = SemanticCapture::in_domain(
        fixture.scene.producers.native_domain(),
        TickLimits::default(),
    )
    .unwrap();
    let foreign_session = MachineScene::with_initial_files(2, &[0], true);
    let foreign_pin = Arc::new(crate::process::PidPin::open(std::process::id()).unwrap());
    {
        let held = fixture.scene.real.h0.0.borrow();
        let negative = fixture.pending_absence(1).unwrap();
        let image = negative.proof.image();
        let pin = negative.pin.clone();
        let endpoint = held.io.endpoint(held.io.slot(1, "C_CreateObject")).unwrap();
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        let attached = fixture.scene.attached.as_ref().unwrap();
        assert!(negative.matches_origin(
            &held.capture,
            &fixture.scene.producers,
            image,
            &pin,
            endpoint,
            attached,
            adapter
        ));
        assert!(!negative.matches_origin(
            &foreign_capture,
            &fixture.scene.producers,
            image,
            &pin,
            endpoint,
            attached,
            adapter
        ));
        assert!(!negative.matches_origin(
            &held.capture,
            &foreign_session.scene.producers,
            image,
            &pin,
            endpoint,
            attached,
            adapter
        ));
        assert!(!negative.matches_origin(
            &held.capture,
            &fixture.scene.producers,
            image,
            &foreign_pin,
            endpoint,
            attached,
            adapter
        ));
        assert!(!negative.matches_origin(
            &held.capture,
            &fixture.scene.producers,
            ImageIdentity {
                task_cookie: image.task_cookie,
                exec_id: image.exec_id + 1
            },
            &pin,
            endpoint,
            attached,
            adapter
        ));
        let other = held.io.endpoint(held.io.slot(2, "C_CreateObject")).unwrap();
        assert!(!negative.matches_origin(
            &held.capture,
            &fixture.scene.producers,
            image,
            &pin,
            other,
            attached,
            adapter
        ));
    }
    fixture.appear(2, 2);
    fixture
        .scene
        .push(std::process::id(), 2, "C_CreateObject", 2);
    fixture.published();
    assert!(fixture.pending_absence(1).is_some() && fixture.ready_birth(2).is_some());
    assert!(fixture.ready_birth(1).is_none());
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        2
    );
    assert_eq!(fixture.reduced_for(2), 1);
    let table = fixture.machine.retained_births_for_test();
    let mut matched_targets = 0;
    for (target, _) in fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
    {
        let witness = table
            .find_ready(&target)
            .expect("the exact actual Ready target must be found across pending B");
        if witness.candidate.receipt.endpoint().file_slot == 0 {
            continue;
        }
        assert_eq!(witness.receipt().domain(), target.bootstrap().domain());
        assert_eq!(witness.candidate.receipt.endpoint().file_slot, 2);
        assert_eq!(witness.receipt(), target.bootstrap());
        matched_targets += 1;
    }
    assert_eq!(
        matched_targets, 1,
        "the mixed-table lookup must not be vacuous"
    );
    let coordinator = &fixture.scene.real.scene.coordinator;
    let before_revision = coordinator.registry().published_revision();
    let before_h3 = coordinator.reference_h3_audit_state();
    let before_births = fixture.native.birth_outcomes.len();
    let before_birth_reads = fixture.native.reads.get().0;
    let negative = fixture.pending_absence(1).unwrap();
    let original_negative = (
        negative.capture,
        Arc::as_ptr(&negative.pin),
        negative.proof.fence(),
    );
    fixture.appear(1, 2);
    fixture
        .scene
        .push(std::process::id(), 1, "C_CreateObject", 3);
    fixture.reach_phase("Births");
    {
        let prepared = fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap();
        let current = prepared
            .current_receipts()
            .iter()
            .find(|receipt| receipt.endpoint().file_slot == 1)
            .unwrap();
        assert!(current.birth_quantum() == Some(fixture.native.preparations.last().unwrap().0));
        assert_eq!(prepared.claims().count(), 1);
        assert_eq!(
            prepared.claims().find_map(|(ordinal, result)| result
                .as_ref()
                .err()
                .map(|reason| (ordinal, *reason))),
            Some((3, AttestationRefusal::ImageSealed)),
            "a new same-image sibling cannot reinterpret C's already converted history"
        );
    }
    let mut original_negative_audited = false;
    for _ in 0..512 {
        if let Some((gap, h3, _, _, _)) = fixture.machine.diagnostic_audit_for_test() {
            assert_eq!(
                gap,
                Some(crate::semantics_objects::journal::JournalGap::ImageTainted)
            );
            assert_eq!(h3, "Clean");
            original_negative_audited = true;
            break;
        }
        fixture.service(1).unwrap();
    }
    assert!(original_negative_audited);
    fixture.published();
    // Runtime §E keeps ImageSealed conservative: this late sibling stays
    // S1Only and its ORIGINAL ImageTainted negative reaches existing C.
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0
    );
    let s1 = |fixture: &MachineScene, file: usize| {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let module = registry
            .module_id_for(&fixture.scene.real.modules[file].0)
            .unwrap();
        let mut rows = registry
            .instance_semantic_edges()
            .filter(|row| row.module == module);
        let row = rows.next().unwrap();
        assert!(rows.next().is_none());
        (
            row.feed.mode(),
            row.feed.reduced(),
            row.api_returns,
            row.semantics.as_ref().unwrap().calls(),
        )
    };
    assert_eq!(
        s1(&fixture, 1),
        (crate::semantics_key_use::FeedMode::S1Only, 0, Some(1), 1),
        "B's actual S1 consumer, independently of the H9 reduced counter"
    );
    assert_eq!(
        s1(&fixture, 2),
        (crate::semantics_key_use::FeedMode::S1Only, 1, Some(1), 1)
    );
    assert_eq!(fixture.native.birth_outcomes.len(), before_births);
    assert_eq!(fixture.native.reads.get().0, before_birth_reads);
    assert!(fixture.ready_birth(1).is_none());
    assert!(fixture.ready_birth(2).is_some());
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.registry().published_revision(),
        before_revision + 1
    );
    assert_eq!(
        coordinator.reference_h3_audit_state(),
        (before_h3.0 + 1, false)
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test(),
        [0; 5]
    );
    let negative = fixture.pending_absence(1).unwrap();
    assert_eq!(
        (
            negative.capture,
            Arc::as_ptr(&negative.pin),
            negative.proof.fence()
        ),
        original_negative
    );

    // A genuine later Continued call remains direct S1. Its birth is
    // offered with the call but refuses at the exact claim (never
    // native): it cannot consume the old absence or recreate a New.
    fixture
        .scene
        .push(std::process::id(), 1, "C_CreateObject", 4);
    fixture.reach_phase("Births");
    let prepared = fixture
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    assert!(
        prepared
            .current_receipts()
            .iter()
            .find(|receipt| receipt.endpoint().file_slot == 1)
            .expect("the same provider has an actual Continued Current")
            .birth_quantum()
            .is_some(),
        "the genuine call's Continued observation offers its birth"
    );
    fixture.published();
    assert_eq!(
        s1(&fixture, 1),
        (crate::semantics_key_use::FeedMode::S1Only, 0, Some(2), 2)
    );
    assert_eq!(fixture.reduced_for(2), 1);
    assert_eq!(fixture.native.birth_outcomes.len(), before_births);
    assert_eq!(fixture.native.reads.get().0, before_birth_reads);
    assert!(fixture.ready_birth(1).is_none());
    let negative = fixture.pending_absence(1).unwrap();
    assert_eq!(
        (
            negative.capture,
            Arc::as_ptr(&negative.pin),
            negative.proof.fence()
        ),
        original_negative
    );
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().joint_feeds(), 0);
    assert_eq!(
        coordinator.registry().published_revision(),
        before_revision + 2
    );
    assert_eq!(
        coordinator.reference_h3_audit_state(),
        (before_h3.0 + 2, false)
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test(),
        [0; 5]
    );
}

#[test]
fn joint_machine_absence_two_new_keys_share_first_conversion() {
    use crate::semantics_objects::journal::BirthKind;
    for order in [[1, 2], [2, 1]] {
        let mut fixture = MachineScene::absence_scene(3);
        fixture.wait_absence(1);
        fixture.wait_absence(2);
        let coordinator = &fixture.scene.real.scene.coordinator;
        let revision = coordinator.registry().published_revision();
        let h3 = coordinator.reference_h3_audit_state();
        assert_eq!(coordinator.registry().joint_feeds(), 1);
        assert!(
            coordinator
                .joint_capture()
                .model()
                .project()
                .objects
                .is_empty()
        );
        fixture.appear(1, 2);
        fixture.appear(2, 2);
        for (at, file) in order.into_iter().enumerate() {
            fixture
                .scene
                .push(std::process::id(), file, "C_CreateObject", at as u64 + 2);
        }
        fixture.reach_phase("Births");
        let original = fixture.native.preparations.last().unwrap().0;
        let coordinator = &fixture.scene.real.scene.coordinator;
        let prepared = coordinator.prepared_semantic_batch().unwrap();
        assert_eq!(prepared.admissions().count(), 2);
        assert_eq!(prepared.claims().count(), 2);
        assert!(
            prepared.claims().all(
                |(ordinal, result)| result.as_ref().is_ok_and(|proof| prepared
                    .admissions()
                    .any(|input| input.h0_ordinal() == ordinal && proof.matches_admitted(input)))
            )
        );
        for file in [1, 2] {
            let receipt = prepared
                .current_receipts()
                .iter()
                .find(|receipt| receipt.endpoint().file_slot == file)
                .unwrap();
            assert!(receipt.birth_quantum() == Some(original));
            assert!(fixture.pending_absence(file).is_some());
            assert!(fixture.ready_birth(file).is_none());
        }
        assert!(
            coordinator
                .joint_capture()
                .model()
                .project()
                .objects
                .is_empty(),
            "B and C's actual keys/claims must both exist BEFORE the first conversion"
        );
        fixture.published();
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().joint_feeds(), 3);
        assert_eq!(coordinator.registry().published_revision(), revision + 1);
        assert_eq!(coordinator.reference_h3_audit_state(), (h3.0 + 1, false));
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .0,
            0
        );
        assert_eq!(
            coordinator.joint_capture().ledger().roles_for_test(),
            [0; 5]
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .model()
                .project()
                .objects
                .iter()
                .filter(|object| object.lifetime == Lifetime::Live)
                .count(),
            2
        );
        let table = fixture.machine.retained_births_for_test();
        assert_eq!(table.ready_for_test().count(), 3);
        let mut targets = 0;
        for (target, _) in coordinator.registry().joint_history_targets() {
            let witness = table
                .find_ready(&target)
                .expect("each exact original Ready must serve its actual target");
            if witness.candidate.receipt.endpoint().file_slot == 0 {
                continue;
            }
            assert_eq!(witness.receipt(), target.bootstrap());
            assert!(witness.original.in_quantum(original));
            assert!(witness.candidate.quantum == original);
            assert_eq!(witness.receipt().birth(), BirthKind::AbsenceAppearance);
            targets += 1;
        }
        assert_eq!(targets, 2);
        for file in [1, 2] {
            assert!(fixture.pending_absence(file).is_none());
            assert!(fixture.ready_birth(file).is_some());
            assert_eq!(fixture.reduced_for(file as usize), 1);
            assert_eq!(
                fixture
                    .native
                    .birth_outcomes
                    .iter()
                    .filter(|(actual, result)| *actual == file
                        && *result == Ok(BirthKind::AbsenceAppearance))
                    .count(),
                1
            );
        }
    }
}

#[test]
fn joint_machine_absence_stale_inputs_end_in_permanent_s1() {
    for stale in ["epoch", "fence", "closure"] {
        let mut fixture = MachineScene::absence_scene(2);
        fixture.wait_absence(1);
        if stale == "closure" {
            let old = fixture.scene.attached.take().unwrap();
            fixture.scene.attached = Some(crate::attach::reseal_test_attachment(
                old,
                fixture.scene.real.lane.subset().pins(),
            ));
        } else if stale == "fence" {
            let caller = fixture
                .scene
                .real
                .scene
                .coordinator
                .adapter()
                .live_id(std::process::id())
                .unwrap();
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_mark_tail(caller);
            fixture.push_quiet();
            fixture.published();
        }
        fixture.appear(1, if stale == "epoch" { 1 } else { 2 });
        fixture
            .scene
            .push(std::process::id(), 1, "C_CreateObject", 2);
        fixture.published();
        assert!(
            fixture.ready_birth(1).is_none(),
            "{stale} cannot mint a replacement receipt"
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feeds(),
            if stale == "epoch" { 1 } else { 0 }
        );
        assert!(
            fixture
                .native
                .birth_outcomes
                .iter()
                .any(|(file, outcome)| *file == 1 && outcome.is_err())
        );
        let first_attempts = fixture
            .native
            .birth_outcomes
            .iter()
            .filter(|(file, _)| *file == 1)
            .count();
        fixture.scene.push(std::process::id(), 1, "C_SignInit", 3);
        fixture.published();
        assert_eq!(
            fixture
                .native
                .birth_outcomes
                .iter()
                .filter(|(file, _)| *file == 1)
                .count(),
            first_attempts,
            "the same-epoch Continued call cannot consume a replacement New"
        );
        assert!(
            fixture.ready_birth(1).is_none(),
            "an actual later Continued observation cannot upgrade S1"
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feeds(),
            if stale == "epoch" { 1 } else { 0 }
        );
    }
}
