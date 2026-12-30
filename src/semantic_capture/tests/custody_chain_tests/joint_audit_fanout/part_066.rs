
/// v080 joint-wedge (b) strand: a fallback-doomed feed with staged calls
/// (production: seals never cover a receiptless feed, so staging never
/// drains — diag-b1 disposed 540+504 at its fences) must keep re-arming:
/// every pass offers one more birth and the doom names it, until a mint
/// unlocks and the lane resumes. RED before the fix: the reseed queue
/// requires drained staging, so re-arm strands once the fence backlog
/// refills — offers stop, doom gaps stop, silence. Twin (green):
/// `joint_birth_names_successor_backoff_before_install` pins the first
/// named doom.
#[test]
fn joint_wedge_doomed_feed_rearms_despite_staged_calls() {
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::{BirthKind, BootstrapReceipt, FallbackFence};

    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    // Q1: healthy install.
    let (mut scene, ingested_q1, attached, _grant) = prepared_birth_originals(1, false, false);
    let mut births = RetainedJointBirths::new();
    let (installed_q1, _) =
        decide_and_finish_births(&mut scene, &ingested_q1, &attached, &mut births);
    assert!(installed_q1 > 0, "Q1 installs, pinning a live table");
    // Commit through the real reduce path so the feed stages (production:
    // seals never cover a receiptless feed, so nothing drains it here).
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    scene.real.scene.coordinator.registry_mut().publish();
    let pid = std::process::id();
    let caller = scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .find_by_image(scene.real.lane.domain(), image)
        .expect("Q1 bound the image")
        .caller();
    let files = vec![0u32];
    // Q2: re-arm directly (the first doomed offer must form), drive,
    // then doom the segment and pose the chain-1 fence with a full
    // backoff.
    assert!(
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .rearm_image_for_reseed(image)
            > 0,
        "Q2 re-arms its key so the doomed birth forms"
    );
    let (ingested_q2, proof) = drive_birth_quantum(&mut scene, pid, caller, &files, 3);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("Q2 prepared")
        .admissions()
        .next()
        .expect("Q2 admitted")
        .instance_key_for_test()
        .clone();
    let doomed = BootstrapReceipt::scripted(proof, BirthKind::AttachObserved, 7, 0);
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_fallback_segment_for_test(&key, false, doomed);
    scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .pose_fallback_fence_for_test(
            &proof,
            FallbackFence {
                fence: 7,
                chain: 1,
                wait: crate::semantics_key_use::RESEED_COOLDOWN_PASSES,
            },
        );
    // The doom probe fires despite staged calls (Q1+Q2 staged, never
    // sealed: the production receiptless condition).
    {
        let coordinator = &scene.real.scene.coordinator;
        let batch = coordinator.prepared_semantic_batch().expect("Q2 prepared");
        let input = batch.admissions().next().expect("Q2 admitted");
        assert!(
            coordinator
                .registry()
                .joint_reselect_segment_doomed(input, &proof),
            "the doom probe fires for the staged doomed feed"
        );
    }
    let mut births = RetainedJointBirths::new();
    let (installed_q2, _) =
        decide_and_finish_births(&mut scene, &ingested_q2, &attached, &mut births);
    assert_eq!(installed_q2, 0, "the doomed birth installs nothing");
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    assert_eq!(
        unavailable_gaps(&scene, "joint_birth_install_successor_backoff"),
        1,
        "Q2 names the backoff wait"
    );
    // Three Births-tail passes (cooldown tick, backoff tick, reseed
    // queue, drain, re-arm — exactly the machine's tail): the doomed
    // feed must re-arm despite its staged calls.
    for pass in 0..3 {
        scene.real.scene.coordinator.tick_reseed_cooldowns();
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .tick_fallback_backoff();
        let queued = scene
            .real
            .scene
            .coordinator
            .queue_reseed_for_awaiting_feeds();
        assert!(
            queued >= 1,
            "pass {pass}: the doomed feed re-arms despite staged calls"
        );
        for image in scene.real.scene.coordinator.drain_joint_reseed_queue() {
            scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut()
                .clear_bootstraps_for_reseed(image.task_cookie, image.exec_id);
            let rearmed = scene
                .real
                .h0
                .0
                .borrow_mut()
                .capture
                .rearm_image_for_reseed(image);
            assert!(rearmed > 0, "pass {pass}: the drain re-arms the image");
        }
    }
    // Q3: the re-armed offer forms and the standing backoff names it
    // (three ticks of twenty served: the wait stands).
    let formed_before = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    let (ingested_q3, _) = drive_birth_quantum(&mut scene, pid, caller, &files, 4);
    let mut births = RetainedJointBirths::new();
    let (installed_q3, _) =
        decide_and_finish_births(&mut scene, &ingested_q3, &attached, &mut births);
    assert_eq!(installed_q3, 0, "still doomed while the backoff stands");
    let formed_after = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed_after > formed_before, "Q3 forms its re-armed offer");
    assert_eq!(
        unavailable_gaps(&scene, "joint_birth_install_successor_backoff"),
        2,
        "Q3 names the standing backoff"
    );
}

/// [`decide_and_finish_births`] with READY marker rows: a retry birth
/// carries no absence, so it consumes through the exec-marker arm
/// (like the handoff re-mint twin), not the absence arm.
fn decide_and_finish_births_ready(
    scene: &mut JointScene,
    ingested: &IngestedRaw,
    attached: &crate::attach::AttachedSemanticSet,
    births: &mut crate::inventory_semantics::RetainedJointBirths,
) -> (usize, usize) {
    let h0 = scene.real.h0.clone();
    let publisher = NativePublisher::build();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            ingested,
            &scene.producers,
            births,
            |offer, absence, input, binding, proof, adapter| {
                let candidate = offer.take();
                let (row, control, _) =
                    publisher.publish_stamped(&["0", "1"], attached.generation());
                let mut rows = NativeBirthRows { row, control };
                let mut owned = h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.validate_birth_candidate(io, &candidate, false)?;
                let witness = capture.finish_birth(
                    candidate, absence.as_ref(), input, binding, attached, proof, adapter, &mut rows,
                )?;
                Ok(witness)
            },
        )
        .unwrap();
    while scene
        .real
        .scene
        .coordinator
        .stage_next_prepared_admission(false, true)
    {}
    assert!(
        scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&scene.real.lane)
    );
    (disposition.installed, disposition.reoffers.len())
}

/// Count published plus staged gaps with one subject and reason.
fn subject_gaps(scene: &JointScene, subject: &str, reason: &str) -> usize {
    let registry = scene.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    registry
        .gaps()
        .iter()
        .chain(staged.iter())
        .filter(|gap| gap.subject == subject && gap.reason == reason)
        .count()
}

/// v080 joint-wedge (b) resume: once a mint unlocks (a superseding
/// birth reaches a fallback-doomed feed whose staging never drained),
/// the birth installs and the drain reseeds Joint in place — disposing
/// the doomed backlog first, counted under the segment's reason —
/// instead of refusing AlreadySelected/NoSegment forever. RED before
/// the fix: the birth refused `Install(AlreadySelected)` and the feed
/// stayed S1Only with no reentry. The mint itself is pinned at the
/// adapter (quarantine-end past a fenced live key); the posed claim
/// mimics it here.
#[test]
fn joint_wedge_superseding_birth_reseeds_staged_doomed_feed() {
    use crate::inventory_present::{JOINT_REENTRY_COMPLETED_REASON, JOINT_REENTRY_SUBJECT};
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::{BirthKind, BootstrapReceipt, FallbackFence};

    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    // Q1: healthy install, committed (the feed stages through reduce).
    let (mut scene, ingested_q1, attached, _grant) = prepared_birth_originals(1, false, false);
    let mut births = RetainedJointBirths::new();
    let (installed_q1, _) =
        decide_and_finish_births(&mut scene, &ingested_q1, &attached, &mut births);
    assert!(installed_q1 > 0, "Q1 installs, pinning a live table");
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    scene.real.scene.coordinator.registry_mut().publish();
    let pid = std::process::id();
    let caller = scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .find_by_image(scene.real.lane.domain(), image)
        .expect("Q1 bound the image")
        .caller();
    let files = vec![0u32];
    // Q2: doom the segment and pose the chain-1 fence; commit so the
    // doomed feed stages (production: nothing drains a receiptless
    // feed).
    assert!(
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .rearm_image_for_reseed(image)
            > 0,
        "Q2 re-arms its key so the doomed birth forms"
    );
    let (ingested_q2, proof) = drive_birth_quantum(&mut scene, pid, caller, &files, 3);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("Q2 prepared")
        .admissions()
        .next()
        .expect("Q2 admitted")
        .instance_key_for_test()
        .clone();
    // The doomed receipt's cut sits at genesis: the reseed's fresh
    // receipt must cut strictly above it (NoProgress otherwise).
    let doomed = BootstrapReceipt::scripted(proof, BirthKind::AttachObserved, 0, 0);
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_fallback_segment_for_test(&key, false, doomed);
    scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .pose_fallback_fence_for_test(
            &proof,
            FallbackFence {
                fence: 7,
                chain: 1,
                wait: crate::semantics_key_use::RESEED_COOLDOWN_PASSES,
            },
        );
    let mut births = RetainedJointBirths::new();
    let (installed_q2, _) =
        decide_and_finish_births(&mut scene, &ingested_q2, &attached, &mut births);
    assert_eq!(installed_q2, 0, "the doomed birth installs nothing");
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    // The production prelude always voids early: raise a real void
    // fence so the reseed consume can fall back past broken novelty.
    {
        let owner = scene.real.scene.coordinator.joint_capture_mut();
        owner.adapter_mut().break_stream_for_test();
        assert!(
            owner
                .void_ingest_break()
                .expect("the test void fits its ledger"),
            "the broken stream raises one void fence"
        );
    }
    // Twenty Births-tail passes (cooldown tick, backoff tick, reseed
    // queue, drain, re-arm — exactly the machine's tail): the doomed
    // feed re-arms every pass despite staged calls, and the backoff
    // serves out.
    for pass in 0..20 {
        scene.real.scene.coordinator.tick_reseed_cooldowns();
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .tick_fallback_backoff();
        assert!(
            scene
                .real
                .scene
                .coordinator
                .queue_reseed_for_awaiting_feeds()
                >= 1,
            "pass {pass}: the doomed feed re-arms despite staged calls"
        );
        for image in scene.real.scene.coordinator.drain_joint_reseed_queue() {
            scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut()
                .clear_bootstraps_for_reseed(image.task_cookie, image.exec_id);
            assert!(
                scene
                    .real
                    .h0
                    .0
                    .borrow_mut()
                    .capture
                    .rearm_image_for_reseed(image)
                    > 0,
                "pass {pass}: the drain re-arms the image"
            );
        }
    }
    // Q3: the mint unlocked (posed superseding claim standing in for
    // the adapter-pinned mint): the birth installs and the drain
    // reseeds Joint in place. READY rows: the retry carries no
    // absence, so it consumes exec-marker.
    let (ingested_q3, _) = drive_birth_quantum(&mut scene, pid, caller, &files, 4);
    scene
        .real
        .scene
        .coordinator
        .pose_first_claim_superseding_for_test();
    let q3_input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("Q3 prepared")
        .admissions()
        .next()
        .expect("Q3 admitted")
        .clone();
    let mut births = RetainedJointBirths::new();
    let (installed_q3, _) =
        decide_and_finish_births_ready(&mut scene, &ingested_q3, &attached, &mut births);
    assert_eq!(
        installed_q3, 1,
        "the superseding birth installs past the doom"
    );
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    scene.real.scene.coordinator.registry_mut().publish();
    assert_eq!(
        subject_gaps(
            &scene,
            JOINT_REENTRY_SUBJECT,
            JOINT_REENTRY_COMPLETED_REASON
        ),
        1,
        "the reseed names its reentry"
    );
    assert!(
        !scene
            .real
            .scene
            .coordinator
            .registry()
            .admitted_feed_is_s1only(&q3_input),
        "the feed resumes Joint"
    );
}

/// The machine's Births arm is the only pass unit that drains a
/// fallback successor backoff (`machine.rs`, the
/// `tick_fallback_backoff` call beside `tick_reseed_cooldowns`): each
/// completed Births pass takes exactly one pass off a posed wait, no
/// other phase does, and the wait ends at zero (the backoff then no
/// longer withholds a successor). Without the tick the wait never
/// drains and the binding never mints.
#[test]
fn joint_machine_births_pass_drains_fallback_backoff() {
    use crate::semantics_objects::journal::FallbackFence;
    const WAIT: u32 = 3;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.reach_phase("Births");
    fixture.reach_phase("Audited");
    let (_, proofs) = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    let proof = proofs.first().expect("a live claim names a proof").1;
    let posed = FallbackFence {
        fence: 1,
        chain: 1,
        wait: WAIT,
    };
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .pose_fallback_fence_for_test(&proof, posed);
    let read = |fixture: &MachineScene| {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        (
            adapter.fallback_fence_for_test(&proof),
            adapter.successor_backoff_for(&proof),
        )
    };
    let mut births_passes = 0u32;
    let mut trace = Vec::new();
    for round in 0..(WAIT + 2) {
        fixture
            .scene
            .push(pid, 0, "C_SignInit", 10 + u64::from(round));
        let mut published = false;
        for _ in 0..512 {
            let before = fixture.machine.diagnostic_snapshot_for_test().0;
            let progress = fixture.service(1).expect("the healthy pass never refuses");
            let after = fixture.machine.diagnostic_snapshot_for_test().0;
            if before == "Births" && after != "Births" {
                births_passes += 1;
            }
            let left = WAIT.saturating_sub(births_passes);
            assert_eq!(
                read(&fixture),
                (
                    Some(FallbackFence {
                        wait: left,
                        ..posed
                    }),
                    (left > 0).then_some(left)
                ),
                "exactly one pass per completed Births arm ({before} -> {after})"
            );
            if progress == crate::inventory_semantics::JointServiceProgress::Published {
                published = true;
                break;
            }
        }
        assert!(published, "round {round} publishes");
        trace.push(births_passes);
    }
    assert!(
        births_passes > WAIT,
        "the rounds ran more Births passes than the wait: {trace:?}"
    );
    assert_eq!(
        read(&fixture),
        (Some(FallbackFence { wait: 0, ..posed }), None),
        "the served backoff no longer withholds a successor"
    );
}

/// The disposed frame's terminal check is the seal's paid scan under the
/// frame's own budget: an unreturned BEGIN waits as future input, a
/// quiet disposed frame audits clean, 97 foreign rows join the table,
/// and the frame delivers
/// with one-unit budgets. Every yielded delivery pays exactly one scan
/// unit; the delivery that advances the consumer pays its credit with
/// zero new units; the total equals rows plus identities. An unmetered
/// check reads the whole table in the first delivery.
#[test]
fn joint_disposed_terminal_check_is_metered() {
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let pid = std::process::id();
    let (begin, _end) = fixture.scene.encoded(pid, 0, "C_SignInit", 2);
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    let mut q1 = fixture.audited(0, 0, &BirthFault);
    {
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
        q1.bind_targets(&ports).unwrap();
        let mut future = false;
        for _ in 0..16 {
            q1.seal_next(&mut ports, &mut births, &BirthFault).unwrap();
            let mut work = 1;
            let mut diagnosis =
                crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
            if q1
                .deliver_next_bounded(&mut ports, &mut work, &mut diagnosis)
                .unwrap()
                == QuantumSealProgress::AwaitFutureInput
            {
                future = true;
                break;
            }
        }
        assert!(future, "the unreturned BEGIN waits as future input");
        q1.finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("genuine waiting BEGIN: {reason:?}"));
    }
    let raw = fixture.scene.prepare(0);
    let disposed = raw
        .dispose_without_ingest(
            fixture.scene.real.scene.coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::Empty,
        )
        .unwrap_or_else(|(_, reason)| panic!("quiet raw: {reason:?}"));
    fixture
        .scene
        .real
        .scene
        .coordinator
        .dispose_prepared_claims_s1();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.scene.real.lane)
    );
    let mut frame = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_disposed_quantum(
            disposed,
            &fixture.scene.producers,
            &fixture.attached,
            &BirthFault,
        )
        .unwrap_or_else(|(_, reason)| panic!("future-only disposed frame: {reason:?}"));
    assert!(frame.failure_for_test().is_none());
    // 97 foreign rows (above every cut, barring nothing) join the table
    // after the clean disposed audit.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
    let mut births = DisposedMustNotReadBirth;
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
    let rows = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(rows > 64, "the table holds past one slice: {rows}");
    let keys = ports.read().1.adapter().key_count_for_test();
    let bound = seal_poll_bound(rows, keys, 1, 1);
    let units0 = ports.read().1.adapter().seal_scan_units_for_test();
    let mut polls = 0usize;
    loop {
        assert!(polls < bound, "the disposed check advances within {bound}");
        frame
            .seal_next(&mut ports, &mut births, &BirthFault)
            .unwrap();
        let units = ports.read().1.adapter().seal_scan_units_for_test();
        let progress = frame.consumer_progress_for_test();
        let mut work = 1;
        let mut diagnosis =
            crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
        let outcome = frame
            .deliver_next_bounded(&mut ports, &mut work, &mut diagnosis)
            .unwrap();
        polls += 1;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - units;
        assert_eq!(work, 0, "delivery {polls} spends its one-unit budget");
        if frame.consumer_progress_for_test() != progress {
            assert_eq!(
                units, 0,
                "the advancing delivery pays its credit, no scan unit"
            );
            break;
        }
        assert_eq!(
            outcome,
            QuantumSealProgress::DeliveryReady,
            "delivery {polls} yields"
        );
        assert_eq!(units, 1, "delivery {polls} pays exactly one scan unit");
    }
    let scan = frame
        .seal_scan_for_test()
        .expect("the frame holds its scan");
    assert!(scan.done);
    assert_eq!(
        ports.read().1.adapter().seal_scan_units_for_test() - units0,
        rows + scan.identities,
        "one unit per row and identity"
    );
    assert_eq!(
        polls,
        rows + scan.identities + 1,
        "one delivery per paid unit, then the advance"
    );
}

// Visit-meter twins for the deciding pass: each scenario runs at
// two grant-map sizes (64 and 4096 background grants) and asserts
// the measured pass stays bounded by the stride plus the batch.
// See `jut_meter` for the registry-level twins and the method.

/// One scripted birth receipt, minted like the Joint scenes: real
/// fixture admission, real key attestation, scripted receipt.
fn meter_receipt() -> crate::semantics_objects::journal::BootstrapReceipt {
    use crate::semantics_objects::journal::tests::AttestationFixture;
    use crate::semantics_objects::journal::{
        BirthKind, BootstrapReceipt, JournalAdapter, JournalLimits, SessionClosureGrant,
    };
    let mut fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut adapter = JournalAdapter::new(JournalLimits::policy());
    let grant = SessionClosureGrant::observe(fixture.attachment());
    let _ = adapter.install_closure_grant(&grant);
    let admitted = fixture.admit_function("C_SignInit");
    let proof = adapter.attest_key(&admitted).expect("key attests");
    BootstrapReceipt::scripted(
        proof,
        BirthKind::ExecMarker,
        0,
        fixture.attachment().generation(),
    )
}

/// Install `n` background joint grants on the scene's registry.
/// The ghost keys never match the scene's staged rows, so grant
/// scans walk the whole map while verdicts stay unchanged.
fn install_background_grants(scene: &mut JointScene, n: u64) {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::instances::InstanceId;
    let receipt = meter_receipt();
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let module = crate::discovery::caller_registry::ModuleKey::Known {
        identity: crate::discovery::identity::KernelFileIdentity::scripted(31, 31, 31031),
        sha256: None,
    };
    for router in 0..n {
        let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
            domain,
            ImageIdentity {
                task_cookie: 300_000 + router,
                exec_id: 3,
            },
            InstanceId::from_raw(300_000 + router),
            module.clone(),
        );
        assert!(
            scene
                .real
                .scene
                .coordinator
                .registry_mut()
                .install_joint_receipt(key, receipt),
            "background grant {router} of {n} installs"
        );
    }
}

/// Zero the registry visit meters on the scene's coordinator.
fn meter_reset(scene: &JointScene) {
    scene
        .real
        .scene
        .coordinator
        .registry()
        .reset_registry_visits_for_test();
    scene
        .real
        .scene
        .coordinator
        .registry()
        .reset_instance_visits_for_test();
}

/// Current (registry, instance) visit readings.
fn meter_visits(scene: &JointScene) -> (usize, usize) {
    (
        scene
            .real
            .scene
            .coordinator
            .registry()
            .registry_visits_for_test(),
        scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_visits_for_test(),
    )
}

/// A deciding pass installs its births identically over 64 or
/// 4096 background grants: the grant map is never scanned per pass.
#[test]
fn meter_decide_ok_visits_stay_bounded() {
    use crate::inventory_semantics::RetainedJointBirths;
    let mut seen: Vec<(usize, usize)> = Vec::new();
    // Full table minus the scene's own two births: background
    // grants must leave headroom or the verdict (not the scan)
    // changes under the twin.
    for n in [64u64, 4094] {
        let (mut scene, ingested, attached, _grant) = prepared_birth_originals(2, false, false);
        install_background_grants(&mut scene, n);
        let mut births = RetainedJointBirths::new();
        let h0 = scene.real.h0.clone();
        let publisher = NativePublisher::build();
        let mut native_calls = 0;
        meter_reset(&scene);
        let disposition = scene
            .real
            .scene
            .coordinator
            .decide_joint_births(
                &ingested,
                &scene.producers,
                &mut births,
                |offer, absence, input, binding, proof, adapter| {
                    let candidate = offer.take();
                    native_calls += 1;
                    let (row, control, _) =
                        publisher.publish_stamped(&["0", "0"], attached.generation());
                    let mut rows = NativeBirthRows { row, control };
                    let mut owned = h0.0.borrow_mut();
                    let HeldH0 { capture, io, .. } = &mut *owned;
                    capture.validate_birth_candidate(io, &candidate, false)?;
                    let witness = capture.finish_birth(
                        candidate, absence.as_ref(), input, binding, &attached, proof, adapter, &mut rows,
                    )?;
                    Ok(witness)
                },
            )
            .unwrap();
        assert_eq!(native_calls, 2, "both births consume over {n} grants");
        assert_eq!(
            disposition.installed, 2,
            "both births install over {n} grants"
        );
        let (registry, instance) = meter_visits(&scene);
        assert!(
            registry <= 128,
            "decide registry visits {registry} stay batch-shaped over {n} grants"
        );
        assert!(
            instance <= 128,
            "decide instance visits {instance} stay batch-shaped over {n} grants"
        );
        seen.push((registry, instance));
    }
    assert!(
        seen[1].0 <= seen[0].0 + 64,
        "decide registry visits do not grow with grants: {seen:?}"
    );
    assert!(
        seen[1].1 <= seen[0].1 + 64,
        "decide instance visits do not grow with grants: {seen:?}"
    );
}
