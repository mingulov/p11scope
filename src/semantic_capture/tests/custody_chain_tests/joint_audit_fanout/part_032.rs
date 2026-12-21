
/// Fence twin: open key tracking, a transient refusal mid-tracking,
/// then re-arm and seal. The fence (not a void disposal) carries the
/// loss: spanned births refuse below it, no row covers the lost
/// window, and a post-fence rebirth tracks cleanly.
#[test]
fn joint_machine_rearm_fences_spanned_key_tracking_for_rebirth() {
    use crate::semantics_objects::journal::{
        BirthKind, BirthRefusal, BootstrapReceipt, SessionBirthGrant,
    };
    let mut fixture = MachineScene::new(1);
    assert!(
        fixture.scene.producers.journal_linked(),
        "the fence is a linked-lane mechanism"
    );
    fixture.prime(1);
    let api_returns = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum()
    };
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.reach_phase("Births");
    fixture.reach_phase("Audited");
    assert!(
        !fixture.native.rows.is_empty(),
        "key tracking is open (live birth witnesses retained)"
    );
    let (claims, proofs) = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    assert!(
        claims > 0 && !proofs.is_empty(),
        "unconverted staging holds live claims (tracking open)"
    );
    // Applied quantum (the fence needs staged history): drive to
    // applied before the refusal.
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => break,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the fenced quantum applies before the refusal");
    let proof = proofs[0].1;
    let baseline_returns = api_returns(&fixture);
    let baseline_reduced = fixture.reduced_for(0);
    let lost_through = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .consumed_through_for_test();
    assert!(lost_through > 0, "the tracked quantum consumed history");
    // Mid-tracking transient at Audited (no seal ran yet).
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed refusal latches mid-tracking"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the tracked quantum re-arms (no demand was bound)"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    // The next collect voids the stuck session across the abandoned
    // quantum: no re-sync (the stream stays intact), and the feed's
    // fence is exactly the lost window.
    fixture.scene.push(pid, 0, "C_CreateObject", 5);
    // The re-arm's scoped void drains first, within a bound derived from
    // the void charge model with per-poll spend asserts; the follow-up
    // collect below (unchanged loop) then fences the lost window.
    let sample = sample_void(&fixture);
    let void_polls = drive_void_polls(&mut fixture, &sample, "rearm void drain");
    assert!(
        void_polls > 1,
        "the void drain spans polls instead of clearing in one"
    );
    let mut fenced = false;
    for _ in 0..64 {
        fixture
            .service(1)
            .expect("the follow-up collect never refuses");
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()),
            "a scoped void breaks nothing and invalidates nothing"
        );
        let registry = fixture.scene.real.scene.coordinator.registry();
        let fence = registry
            .instance_semantic_edges()
            .next()
            .expect("the provider keeps its feed")
            .feed
            .segment_fence_for_test();
        if fence == Some(lost_through) {
            fenced = true;
            break;
        }
    }
    assert!(fenced, "the follow-up collect fences the lost window");
    // Spanned births refuse below the fence; a post-fence rebirth is not fenced.
    let generation = fixture.scene.attached.as_ref().unwrap().generation();
    let adapter = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter();
    assert_eq!(
        BootstrapReceipt::attest(
            adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                lost_through - 1,
                generation
            )
        ),
        Err(BirthRefusal::BelowVoidFence),
        "a birth inside the lost window refuses"
    );
    // The resumable fallback close went through the delivery arm's
    // R10 hook and fenced no key there: only the void's fence holds.
    assert_eq!(
        adapter.fallback_fence_count_for_test(),
        0,
        "a resumable fallback close records no fallback fence"
    );
    assert_eq!(adapter.fallback_fence_for_test(&proof), None);
    assert_ne!(
        BootstrapReceipt::attest(
            adapter,
            &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, lost_through, generation)
        ),
        Err(BirthRefusal::BelowVoidFence),
        "a birth at the fence resumes past the loss"
    );
    // No row covers the lost window: only the fresh probe joins and
    // reduces, as transitional fallback loss (its rebirth seals
    // exact next).
    assert_eq!(
        api_returns(&fixture),
        baseline_returns + 1,
        "only the fresh probe joins, as transitional fallback loss"
    );
    assert_eq!(
        fixture.reduced_for(0),
        baseline_reduced + 1,
        "only the fresh probe reduces, as transitional fallback loss"
    );
    // The fenced quantum's publish may still be in flight (its loss
    // polls resume on budgeted visits): drain it to Idle so the
    // rebirth below starts from a clean lane and prepares anew
    // instead of publishing the retained audit.
    for _ in 0..64 {
        if fixture.machine.diagnostic_snapshot_for_test().0 == "Idle" {
            break;
        }
        fixture.service(1).expect("the publish tail never refuses");
    }
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Idle",
        "the fenced publish completes before the rebirth"
    );
    // Post-fence rebirth tracks cleanly: publish new work past the
    // fence. The seal meets the fenced history and retains S1: the
    // probe reduces direct while Joint certifies none of the lost
    // window.
    let preparations_before = fixture.native.preparations.len();
    let direct_before_rebirth = fixture.direct_fallback_total();
    fixture.scene.push(pid, 0, "C_CreateObject", 6);
    fixture.published_labeled("post-fence rebirth", None);
    assert!(
        fixture.machine.disposition_reason().is_none(),
        "the rebirth never latches"
    );
    assert!(
        fixture.native.preparations.len() > preparations_before,
        "the rebirth prepares anew, not a replay"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0,
        "the fenced key never resumes Joint; its calls stay S1"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_before_rebirth,
        "the post-fence probe holds for rebirth instead of reducing direct"
    );
    assert_eq!(
        fixture.staged_total(),
        0,
        "the post-fence probe holds outside the feed while its rebirth installs"
    );
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the lane accepts the rebirth completion commit"
    );
    fixture.published_labeled("post-fence rebirth completes", None);
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_before_rebirth,
        "the rebirthed probe reduces nothing direct yet"
    );
    fixture.scene.push(pid, 0, "C_CreateObject", 7);
    fixture.published_labeled("post-fence rebirth seals", None);
    assert!(
        fixture.machine.disposition_reason().is_none(),
        "the rebirth completion never latches"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0,
        "the fenced key never resumes Joint past rebirth either"
    );
    assert!(
        watchdog_scope_gaps(&fixture)
            .iter()
            .any(|(subject, _)| subject == "Joint key operations unavailable; retained S1"),
        "the S1-retained fallback is disclosed"
    );
}

/// Stopped twin: a lane whose adapter stopped cannot re-sync the next
/// collect, so the re-arm is refused at once instead of spending the
/// per-run bound on recoveries that can never land.
#[test]
fn joint_machine_stopped_adapter_refusal_stops_at_once() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.refuse_at_audited(2);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .stop_for_test();
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "a stopped adapter never re-arms"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::CannotResync),
        "the stop names the stream that cannot re-sync"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        0,
        "no re-arm is spent"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "a refused re-arm leaves the publication for the hold's own abandon"
    );
    assert!(
        !fixture
            .all_gap_subjects()
            .iter()
            .any(|seen| seen == QUANTUM_ABANDONED),
        "no re-arm is named"
    );
}

/// Frameless twin: an Audited latch whose frame a prior abandon
/// consumed has nothing left to abandon, so the re-arm is refused
/// and the stop names the missing frame.
#[test]
fn joint_machine_frameless_audited_refusal_names_the_missing_frame() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.refuse_at_audited(2);
    assert!(
        fixture.machine.take_abandoned_frame().is_some(),
        "the Audited phase retains its frame before the take"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "an Audited latch without a frame never re-arms"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::FrameMissing),
        "the stop names the missing frame"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
}

/// Finished-lane twin: a lane that already finished cannot re-arm,
/// so the re-arm is refused and the stop names the lane.
#[test]
fn joint_machine_finished_lane_refusal_names_the_lane() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.refuse_at_audited(2);
    let _ = fixture.scene.real.lane.finish_semantic_stop();
    assert!(
        fixture.scene.real.lane.is_finished(),
        "the finished pose lands on the scene lane"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "a finished lane never re-arms"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::LaneNotLive),
        "the stop names the lane that is no longer live"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
}

/// Outside-pass twin: the unlinked discovery reader stops the lane
/// without an eligibility check, so its refusal can latch at Audited
/// with the frame held; the re-arm is refused and the stop names the
/// outside pass instead of a spent re-arm.
#[test]
fn joint_machine_unlinked_discovery_refusal_names_the_outside_pass() {
    let mut fixture = MachineScene::unlinked(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
    fixture.machine.pose_no_progress_poll_for_test(true);
    fixture.reach_phase("Audited");
    assert!(
        fixture
            .machine
            .retained_consumer_progress_for_test()
            .is_some(),
        "the Audited phase holds its frame before the reader fails"
    );
    let mut discovery = LiveMachineDiscovery::bytes(vec![vec![0; 17]]);
    discovery.fail_read = true;
    fixture.live_discovery = Some(discovery);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the failed reader latches the running machine"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Audited",
        "the outside refusal latches at Audited"
    );
    assert!(
        fixture
            .machine
            .retained_consumer_progress_for_test()
            .is_some(),
        "the frame stays held across the outside stop"
    );
    assert_eq!(
        fixture.live_discovery.as_ref().unwrap().calls,
        1,
        "the stop comes from the discovery reader"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "an outside-pass refusal never re-arms"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::Consumed),
        "the stop names the refusal from outside the audited pass"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        0,
        "no re-arm is spent"
    );
}

#[test]
fn joint_machine_empty_disposition_requires_actual_quiet_original() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;

    for native_loss in [false, true] {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        let before = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .model()
            .project();
        assert!(
            before
                .objects
                .iter()
                .any(|object| object.lifetime == Lifetime::Live)
        );
        let reduced = fixture.reduced();
        let h3 = fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state();
        let revision = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        fixture.machine.begin_commit(false).unwrap();
        // Idle first walks the retained Ready/absence subjects. A single
        // budget-one action need not have polled the original cursor yet.
        for _ in 0..128 {
            if fixture.machine.diagnostic_snapshot_for_test().0 == "Collecting" {
                break;
            }
            fixture.service(1).unwrap();
        }
        assert_eq!(
            fixture.machine.diagnostic_snapshot_for_test().0,
            "Collecting"
        );
        let original = fixture.machine.retained_raw_for_test().unwrap();
        let identity = original.h0_identity();
        assert_eq!(
            original.can_dispose_empty(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter(),
                &fixture.scene.producers,
            ),
            Err(RawQuantumRefusal::H0Undelivered),
            "a real empty poll does not replace actual H0 disposition"
        );
        for _ in 0..128 {
            if fixture.machine.diagnostic_snapshot_for_test().0 == "Ingesting" {
                break;
            }
            fixture.service(1).unwrap();
        }
        assert_eq!(
            fixture.machine.diagnostic_snapshot_for_test().0,
            "Ingesting"
        );
        let boundary = fixture.scene.drain.consumption_cut().unwrap();
        let coordinator = &fixture.scene.real.scene.coordinator;
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        let claims = coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        let charged = coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes;
        let original = fixture.machine.retained_raw_for_test().unwrap();
        assert!(original.h0_identity() == identity);
        assert_eq!(
            original.can_dispose_empty(
                coordinator.joint_capture().adapter(),
                &fixture.scene.producers
            ),
            Ok(true)
        );
        let foreign = SessionDrainProducers::test_pair(
            fixture.scene.producers.native_domain(),
            crate::events::EventsDomain::test_standin(fixture.scene.producers.events_id()),
        );
        assert_eq!(
            original.can_dispose_empty(coordinator.joint_capture().adapter(), &foreign),
            Err(RawQuantumRefusal::ForeignCapture)
        );
        let foreign_owner = crate::semantics_objects::journal::joint_driver::JointCaptureOwner::new(
            crate::semantics_objects::journal::JournalLimits::policy(),
            coordinator.registry().semantic_storage_reserver(),
        );
        assert!(
            original
                .can_dispose_empty(foreign_owner.adapter(), &fixture.scene.producers)
                .is_err()
        );
        drop(foreign_owner);
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(
            coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes,
            charged
        );
        assert_eq!(coordinator.reference_h3_audit_state(), h3);
        assert_eq!(coordinator.registry().published_revision(), revision);
        assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        if native_loss {
            fixture
                .scene
                .real
                .h0
                .0
                .borrow()
                .io
                .script
                .fault_cell
                .store(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                fixture
                    .machine
                    .retained_raw_for_test()
                    .unwrap()
                    .can_dispose_empty(
                        fixture
                            .scene
                            .real
                            .scene
                            .coordinator
                            .joint_capture()
                            .adapter(),
                        &fixture.scene.producers,
                    ),
                Ok(true),
                "this read-only route cannot substitute for the later fresh native audit"
            );
        }
        let mut saw_empty = false;
        let mut saw_fault = false;
        let mut published = false;
        for _ in 0..128 {
            let progress = fixture.service(1).unwrap();
            if let Some(disposed) = fixture.machine.retained_negative_for_test() {
                assert_eq!(disposed.reason(), RawDisposeReason::Empty);
                assert!(disposed.identity() == identity);
                saw_empty = true;
            }
            if let Some((gap, _, _, _, _)) = fixture.machine.diagnostic_audit_for_test() {
                assert_eq!(gap, None, "the native move absorbs; no audit gap");
                saw_fault |= gap == Some(JournalGap::FaultChanged);
            }
            if progress == crate::inventory_semantics::JointServiceProgress::Published {
                published = true;
                break;
            }
        }
        assert!(saw_empty && published);
        assert!(!saw_fault, "no audit gap in either arm");
        assert_eq!(fixture.reduced(), reduced);
        let coordinator = &fixture.scene.real.scene.coordinator;
        if native_loss {
            let diagnosis = coordinator.joint_capture().adapter().joint_void_diagnosis();
            assert_eq!(
                (
                    diagnosis.audit_fault_absorbed_chain,
                    diagnosis.audit_fault_absorbed_reread,
                    diagnosis.void_audit
                ),
                (0, 1, 0),
                "the moved cell absorbs as reread without voiding"
            );
        }
        assert_eq!(coordinator.registry().published_revision(), revision + 1);
        assert_eq!(coordinator.reference_h3_audit_state(), (h3.0 + 1, false));
        let after = coordinator.joint_capture().model().project();
        assert_eq!(
            after, before,
            "the absorb invalidates nothing; the retained live object stands"
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
        assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        assert!(matches!(
            fixture.poll_commit(0).unwrap(),
            JointCommitProgress::Published(_)
        ));
        assert!(matches!(
            fixture.poll_commit(0).unwrap(),
            JointCommitProgress::Pending
        ));
    }
}

#[derive(Clone, Copy)]
enum PublicationReceipts {
    All,
    Missing,
    Capacity(usize),
}

/// Stop the existing genuine collection/admission seam before its original
/// New receipts move. Registry registration remains staged, not selected.
fn prepared_birth_originals(
    providers: usize,
    repeated_key: bool,
    stop_after_first_claim: bool,
) -> (
    JointScene,
    IngestedRaw,
    crate::attach::AttachedSemanticSet,
    SessionDrainGrant,
) {
    prepared_birth_with_claim_predecessor(providers, repeated_key, stop_after_first_claim, false)
}

fn prepared_birth_with_claim_predecessor(
    providers: usize,
    repeated_key: bool,
    stop_after_first_claim: bool,
    refused_predecessor: bool,
) -> (
    JointScene,
    IngestedRaw,
    crate::attach::AttachedSemanticSet,
    SessionDrainGrant,
) {
    prepared_birth_with_flags(
        providers,
        repeated_key,
        stop_after_first_claim,
        refused_predecessor,
        false,
    )
}

fn prepared_plain_s1_birth_originals(
    providers: usize,
    repeated_key: bool,
) -> (
    JointScene,
    IngestedRaw,
    crate::attach::AttachedSemanticSet,
    SessionDrainGrant,
) {
    prepared_birth_with_flags(providers, repeated_key, false, false, true)
}

fn prepared_birth_with_flags(
    providers: usize,
    repeated_key: bool,
    stop_after_first_claim: bool,
    refused_predecessor: bool,
    plain_s1: bool,
) -> (
    JointScene,
    IngestedRaw,
    crate::attach::AttachedSemanticSet,
    SessionDrainGrant,
) {
    let (held, attached) =
        HeldProviders::with_attachment(providers, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let caller = scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    let files = (0..providers as u32).collect::<Vec<_>>();
    if refused_predecessor {
        assert_eq!(
            (providers, repeated_key, stop_after_first_claim),
            (1, true, false)
        );
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .restrict_thread_floors_for_test(1);
        let (_, first) = scene.encoded(pid, 0, "C_CreateObject", 1);
        let (begin, end) = scene.encoded(pid, 0, "C_CreateObject", 2);
        let mut ordinary = first[24..392].to_vec();
        let thread = std::mem::offset_of!(p11scope_ebpf_common::Event, pid_tgid);
        ordinary[thread..thread + 8]
            .copy_from_slice(&((u64::from(pid) << 32) | u64::from(pid + 1)).to_le_bytes());
        scene.drain.source_mut().push_record(begin.to_vec());
        scene.drain.source_mut().push_record(ordinary);
        scene.drain.source_mut().push_record(end.to_vec());
    } else {
        for file in &files {
            scene.push(pid, *file, "C_CreateObject", u64::from(*file) + 1);
        }
        if repeated_key {
            scene.push(pid, 0, "C_CreateObject", providers as u64 + 1);
        }
    }
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &files);
    scene.prepare_batch(batch, providers + usize::from(repeated_key));
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let (ingested, _, grant) = scene.ingest_with_grant(raw);
    if plain_s1 {
        scene
            .real
            .scene
            .coordinator
            .misalign_next_prepared_ordinal_for_test();
    }
    let mut count = 0;
    while let Some((_, claim)) = scene
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&scene.producers, &ingested)
        .unwrap()
    {
        count += 1;
        if refused_predecessor && count == 1 {
            assert_eq!(claim, Err(AttestationRefusal::ClaimsExhausted));
        } else {
            assert_eq!(claim.is_ok(), !stop_after_first_claim || count == 1);
        }
        if stop_after_first_claim && count == 1 {
            let (adapter, model) = scene.real.scene.coordinator.joint_capture_mut().parts();
            adapter.stop(model);
        }
    }
    if plain_s1 {
        assert_eq!(
            count, 0,
            "the misaligned admission is retained as plain S1, never claimed"
        );
    } else {
        assert_eq!(count, providers + usize::from(repeated_key));
    }
    let attached = attachment(&mut scene);
    assert!(
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    (scene, ingested, attached, grant)
}
