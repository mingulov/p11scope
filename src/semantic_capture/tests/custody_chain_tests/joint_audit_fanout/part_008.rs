
#[test]
fn joint_machine_abandon_finishes_an_applied_publication() {
    use crate::inventory_semantics::JointServiceProgress;
    // The exit-hold abandon finishes an applied publication the seal
    // never completed: it disposes the retained frame without seal
    // proof, finishes the applied registry work, stages the named
    // loss gap, and the later plain commit succeeds.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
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
    assert!(
        applied,
        "the seal takes more than one poll to publish its consumers"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the unfinished publication still pends"
    );
    assert!(
        fixture
            .scene
            .real
            .lane
            .take_joint_frame_for_abandon()
            .is_none(),
        "the fixture drives its machine beside the lane, not inside it"
    );
    let frame = fixture.machine.take_abandoned_frame();
    assert!(frame.is_some(), "the Audited phase retains its frame");
    {
        let scene = &mut fixture.scene.real;
        scene
            .scene
            .coordinator
            .abandon_unfinished_joint_publication(
                &mut scene.lane,
                frame,
                "test abandon".to_string(),
            );
    }
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon finishes the applied publication"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(subject, _)| subject == "unfinished joint publication abandoned"),
        "the abandon stages its named gap"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}

#[test]
fn joint_machine_abandon_drains_a_stranded_prepared_batch() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // A Prepared batch stranded by the latch drains S1-direct and
    // mints its H3 at abandon: no Prepared blocker survives to wedge
    // later finalizations, and the later plain commit succeeds.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    let mut stranded = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .is_some()
        {
            stranded = true;
            break;
        }
    }
    assert!(
        stranded,
        "the drive strands a prepared batch on its way to Staging"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the prepared commit pends its publication"
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied(),
        "the stranded batch never reached the seal"
    );
    assert!(
        fixture
            .scene
            .real
            .lane
            .take_joint_frame_for_abandon()
            .is_none(),
        "the fixture drives its machine beside the lane, not inside it"
    );
    assert!(
        fixture.machine.take_abandoned_frame().is_none(),
        "no audit frame exists before the audit"
    );
    {
        let scene = &mut fixture.scene.real;
        scene
            .scene
            .coordinator
            .abandon_unfinished_joint_publication(
                &mut scene.lane,
                None,
                "test abandon".to_string(),
            );
    }
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .is_none(),
        "the abandon drains the stranded batch"
    );
    let minted = fixture.scene.real.scene.coordinator.take_h3_disposition();
    assert!(
        !matches!(
            minted,
            H3DispositionEvidence::Clean {
                staged_max: 0,
                pending_floor: None,
            }
        ),
        "the drain mints its H3 instead of leaving genesis: {minted:?}"
    );
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon clears the unfinished publication"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}

#[test]
fn joint_machine_abandon_drops_a_stranded_collected_batch() {
    use crate::inventory_semantics::JointServiceProgress;
    // A Collected batch stranded between preparation and staging
    // drops through the audited path at abandon: the publication
    // cancels, the named gap stages, and the later plain commit
    // succeeds. The drop's H3 shed shadow is pinned at the helper.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    let mut stranded = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        let coordinator = &fixture.scene.real.scene.coordinator;
        if coordinator.publication_pending()
            && coordinator.prepared_semantic_batch().is_none()
            && fixture.machine.diagnostic_snapshot_for_test().0 == "PreparingAdmissions"
        {
            stranded = true;
            break;
        }
    }
    assert!(
        stranded,
        "the drive strands a collected batch between preparation and staging"
    );
    {
        let scene = &mut fixture.scene.real;
        scene
            .scene
            .coordinator
            .abandon_unfinished_joint_publication(
                &mut scene.lane,
                None,
                "test abandon".to_string(),
            );
    }
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon clears the unfinished publication"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(subject, _)| subject == "unfinished joint publication abandoned"),
        "the abandon stages its named gap"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}

/// A real three-call machine driven past its audit until the commit
/// applies its registry phase. With `pool_pressure` the semantic pool
/// has no room left when the commit applies, so the seal-target
/// binding allocation refuses and the phase stays applied but unbound;
/// the pressure is released before return. Without it the targets
/// bind on the same poll.
fn applied_publication_scene(pool_pressure: bool) -> MachineScene {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.reach_phase("Audited");
    let room = {
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert!(
            coordinator.publication_pending(),
            "the audit pends its publication"
        );
        assert!(
            !coordinator.registry().joint_publication_applied(),
            "no poll applied it yet"
        );
        let snapshot = coordinator.registry().semantic_resource_snapshot();
        snapshot.limit_bytes - snapshot.charged_bytes
    };
    if pool_pressure {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .clamp_semantic_resource_room_for_test(0);
    }
    let mut applied = false;
    for _ in 0..64 {
        let step = fixture.service(1);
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
        match step {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the commit refused before it applied: {reason:?}"),
        }
    }
    if pool_pressure {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .clamp_semantic_resource_room_for_test(room);
    }
    assert!(applied, "the commit applied its registry phase");
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the applied publication still pends"
    );
    fixture
}

/// A scene's named abandon gaps, published or still staged.
fn abandon_gaps(fixture: &MachineScene) -> Vec<String> {
    let registry = fixture.scene.real.scene.coordinator.registry();
    registry
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .chain(registry.staged_scope_gaps_for_test())
        .filter(|(subject, _)| subject == "unfinished joint publication abandoned")
        .map(|(_, reason)| reason)
        .collect()
}

/// Pool pressure on the commit's seal-target binding leaves the real
/// publication applied but unbound. The abandon finishes it from the
/// registry's record: nothing pends, one named gap says why, and the
/// later plain commit succeeds. (Before the total abandon this phase
/// stayed standing, silently, with no gap.)
#[test]
fn joint_machine_abandon_finishes_an_applied_unbound_publication() {
    use crate::discovery::engine::inventory_coordinator::{
        JointAbandonOutcome, JointFrameEvidence, RegistryJointPhase,
    };
    let mut fixture = applied_publication_scene(true);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_publication_phase()
            .registry,
        RegistryJointPhase::AppliedUnbound,
        "the binding allocation refused after the apply"
    );
    let frame = fixture.machine.take_abandoned_frame();
    assert!(frame.is_some(), "the Audited phase retains its frame");
    let before = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let record = {
        let scene = &mut fixture.scene.real;
        scene
            .scene
            .coordinator
            .abandon_unfinished_joint_publication(
                &mut scene.lane,
                frame,
                "test abandon".to_string(),
            )
    };
    assert_eq!(record.phase.registry, RegistryJointPhase::AppliedUnbound);
    assert!(record.phase.context, "the coordinator held its context");
    assert_eq!(record.evidence, JointFrameEvidence::Matching);
    assert_eq!(record.outcome, JointAbandonOutcome::FinishedFromRecord);
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "nothing pends past the abandon"
    );
    assert_eq!(
        abandon_gaps(&fixture),
        vec!["test abandon; it applied before its seal targets bound".to_string()]
    );
    // The record finish completes the publication: releases flush and
    // the applied facts publish at a new revision.
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert!(
        registry.published_revision() > before,
        "the finish publishes"
    );
    assert_eq!(registry.published_revision(), registry.facts_revision());
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .expect("the later plain commit succeeds");
}

/// Every applied real phase abandons without its frame too (a hold
/// whose machine is not at its audit hands none): finished from the
/// record, named, nothing pending, the plain commit succeeds.
#[test]
fn joint_machine_abandon_finishes_applied_phases_without_their_frame() {
    use crate::discovery::engine::inventory_coordinator::{
        JointAbandonOutcome, JointFrameEvidence, RegistryJointPhase,
    };
    for (pressure, phase, reason) in [
        (
            true,
            RegistryJointPhase::AppliedUnbound,
            "test abandon; it applied before its seal targets bound",
        ),
        (
            false,
            RegistryJointPhase::AppliedBound,
            "test abandon; its frame was not retained; \
             3 assigned calls of 1 processes waited for it",
        ),
    ] {
        let mut fixture = applied_publication_scene(pressure);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_publication_phase()
                .registry,
            phase
        );
        let record = {
            let scene = &mut fixture.scene.real;
            scene
                .scene
                .coordinator
                .abandon_unfinished_joint_publication(
                    &mut scene.lane,
                    None,
                    "test abandon".to_string(),
                )
        };
        assert_eq!(record.evidence, JointFrameEvidence::Missing, "{phase:?}");
        assert_eq!(
            record.outcome,
            JointAbandonOutcome::FinishedFromRecord,
            "{phase:?}"
        );
        assert!(
            !fixture.scene.real.scene.coordinator.publication_pending(),
            "{phase:?}: nothing pends"
        );
        assert_eq!(
            abandon_gaps(&fixture),
            vec![reason.to_string()],
            "{phase:?}"
        );
        fixture
            .scene
            .real
            .scene
            .coordinator
            .commit_batch(false)
            .expect("the later plain commit succeeds");
    }
}

/// A frame that is not the retained phase's original: a real Audited
/// machine's frame beside a registry phase posed for another
/// publication (applied, targets bound). The abandon names the frame
/// Foreign, finishes from the record with its own clause, and leaves
/// nothing pending; the plain commit after it succeeds.
#[test]
fn joint_machine_abandon_finishes_beside_a_foreign_frame() {
    use crate::discovery::engine::inventory_coordinator::{
        JointAbandonOutcome, JointFrameEvidence, RegistryJointPhase,
    };
    let mut fixture = unapplied_publication_scene();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_joint_phase_for_test(true, true);
    let frame = fixture.machine.take_abandoned_frame();
    assert!(frame.is_some(), "the Audited phase retains its frame");
    let record = {
        let scene = &mut fixture.scene.real;
        scene
            .scene
            .coordinator
            .abandon_unfinished_joint_publication(
                &mut scene.lane,
                frame,
                "test abandon".to_string(),
            )
    };
    assert_eq!(record.phase.registry, RegistryJointPhase::AppliedBound);
    assert_eq!(record.evidence, JointFrameEvidence::Foreign);
    assert_eq!(record.outcome, JointAbandonOutcome::FinishedFromRecord);
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "nothing pends past the abandon"
    );
    assert_eq!(
        abandon_gaps(&fixture),
        vec!["test abandon; its frame did not match".to_string()]
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .expect("the later plain commit succeeds");
}

/// A real Audited, not yet applied publication, for the terminal
/// path cells.
fn unapplied_publication_scene() -> MachineScene {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.reach_phase("Audited");
    assert!(fixture.scene.real.scene.coordinator.publication_pending());
    fixture
}

/// The terminal-path × real-phase cells: for every reachable real
/// phase (unapplied, applied-unbound under pool pressure,
/// applied-bound) and every terminal path, the one terminal owner
/// resolves the standing publication whether a seated lane or a
/// winding owns it: one typed record names the path, the owner and
/// the phase, nothing pends, one named abandon gap stages, and the
/// plain commit after it succeeds. The settle bound is zero, so the
/// settling paths hold at once. A drop-path abandon warns its operator
/// line once (no commit follows the drop).
///
/// The phase dimension is real (a real machine leaves each phase).
/// The path dimension is the real entry for the direct stop, the
/// stuck hold, the final dispatcher and the drop; the retained entry
/// and the retained block call the owner directly with their path
/// (their real call sites are pinned by the owner census; the real
/// retained entry is driven by the retained winding twin). Of the 54
/// cells, the 3 Seated × RetainedDispose cells are owner-arm unit
/// cells: production disposes a block through the owner only when no
/// seated Joint lane resumes it.
#[test]
fn terminal_paths_resolve_every_real_publication_phase() {
    use crate::discovery::engine::inventory_coordinator::RegistryJointPhase;
    use crate::inventory::{PublicationOwner, TerminalPath, TerminalResolution};
    use crate::inventory::{TerminalSeatForTest, run_terminal_path_for_test};
    let paths = [
        TerminalPath::DirectStop,
        TerminalPath::RetainedEntry,
        TerminalPath::RetainedStuck,
        TerminalPath::RetainedDispose,
        TerminalPath::FinalDispatch,
        TerminalPath::Drop,
    ];
    let mut cells = 0;
    for phase in [
        RegistryJointPhase::UnappliedUnbound,
        RegistryJointPhase::AppliedUnbound,
        RegistryJointPhase::AppliedBound,
    ] {
        for seat in [
            TerminalSeatForTest::Seated,
            TerminalSeatForTest::Winding,
            TerminalSeatForTest::Orphan,
        ] {
            for path in paths {
                let mut fixture = match phase {
                    RegistryJointPhase::UnappliedUnbound => unapplied_publication_scene(),
                    RegistryJointPhase::AppliedUnbound => applied_publication_scene(true),
                    RegistryJointPhase::AppliedBound => applied_publication_scene(false),
                    RegistryJointPhase::Absent | RegistryJointPhase::UnappliedBound => {
                        unreachable!("not a real phase cell")
                    }
                };
                let cell = format!("{phase:?} {seat:?} {path:?}");
                assert_eq!(
                    fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .joint_publication_phase()
                        .registry,
                    phase,
                    "{cell}: the real machine left this phase"
                );
                let real = &mut fixture.scene.real;
                let spare = RealScene::new(1);
                let lane = std::mem::replace(&mut real.lane, spare.lane);
                let (records, warned) =
                    run_terminal_path_for_test(&mut real.scene.coordinator, lane, seat, path);
                let owned: Vec<_> = records
                    .iter()
                    .filter(|record| record.path == path)
                    .collect();
                let expected_owner = match seat {
                    TerminalSeatForTest::Seated => PublicationOwner::Seated,
                    TerminalSeatForTest::Winding => PublicationOwner::Winding,
                    TerminalSeatForTest::Orphan => PublicationOwner::Orphan,
                };
                let retained_seated = seat == TerminalSeatForTest::Seated
                    && matches!(
                        path,
                        TerminalPath::RetainedEntry | TerminalPath::RetainedDispose
                    );
                assert_eq!(owned.len(), 1, "{cell}: one owner pass: {records:?}");
                let drop_line = crate::inventory::drop_abandon_line_for_test();
                if path == TerminalPath::Drop || retained_seated {
                    assert_eq!(
                        warned.iter().filter(|line| **line == drop_line).count(),
                        1,
                        "{cell}: the drop abandon warns once: {warned:?}"
                    );
                }
                assert_eq!(owned[0].owner, expected_owner, "{cell}");
                assert_eq!(owned[0].phase.registry, phase, "{cell}");
                if retained_seated {
                    // The retained seated commit poll resumes it; the
                    // drop that ends the fixture then abandons it.
                    assert_eq!(
                        owned[0].resolution,
                        TerminalResolution::SeatedCommitResumes,
                        "{cell}"
                    );
                    let dropped: Vec<_> = records
                        .iter()
                        .filter(|record| record.path == TerminalPath::Drop)
                        .collect();
                    assert_eq!(dropped.len(), 1, "{cell}");
                    assert_eq!(
                        dropped[0].resolution,
                        TerminalResolution::Abandoned,
                        "{cell}"
                    );
                } else {
                    assert_eq!(owned[0].resolution, TerminalResolution::Abandoned, "{cell}");
                }
                assert!(
                    !fixture.scene.real.scene.coordinator.publication_pending(),
                    "{cell}: nothing pends"
                );
                let named = abandon_gaps(&fixture);
                assert_eq!(named.len(), 1, "{cell}: one named abandon: {named:?}");
                if seat == TerminalSeatForTest::Orphan {
                    assert!(
                        named[0].starts_with(&format!("{}; no lane owned it", path.cause())),
                        "{cell}: the owner names the ownerless abandon: {named:?}"
                    );
                } else {
                    // An owned publication is resolved by its owner's
                    // arm (with its lane), never by the ownerless arm
                    // or the backstop.
                    assert!(
                        !named[0].contains("no lane owned it")
                            && !named[0].contains("its owner left it standing"),
                        "{cell}: the owner's arm resolved it: {named:?}"
                    );
                }
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .commit_batch(false)
                    .unwrap_or_else(|error| panic!("{cell}: the plain commit succeeds: {error:#}"));
                cells += 1;
            }
        }
    }
    assert_eq!(cells, 54, "every real phase × seat × path cell ran");
}

#[test]
fn joint_finish_completion_certifies_the_final_drain() {
    // A healthy joint finish proves its own drain (Q observed, discovery
    // drained to Q, the retained original sealed and delivered at Q,
    // producers frozen): completion records the stop certification
    // instead of leaving the lane's drain unproven.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("drain prefix", None);
    fixture.enable_finish_fixture(vec![]);
    fixture.begin_finish().unwrap();
    fixture.finish_published();
    assert!(fixture.scene.real.lane.is_finished());
    let summary = fixture.scene.real.lane.semantic_summary();
    assert_eq!(
        summary.stop_quiescence,
        crate::inventory_semantics::SemanticStopQuiescence::Quiesced
    );
    assert_eq!(summary.final_drain, Some(true));
}

#[test]
fn joint_finish_at_q_coverage_loss_quiesces_without_certifying_final_drain() {
    // With no key-operation consumers (the v0.5.0 live shape), a discarded
    // reservation still permits quiescence. Its CoverageFailed report must
    // survive later healthy at-Q ticks and forbid a lossless-drain claim.
    for (discard, expected_drain) in [(false, true), (true, false)] {
        let mut fixture = MachineScene::new(1);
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
        fixture.enable_finish_fixture(vec![]);
        if discard {
            fixture.scene.drain.source_mut().push_discard();
        }
        fixture.begin_finish().unwrap();
        fixture.finish_published();
        assert_eq!(fixture.scene.drain.source().remaining(), 0);
        assert_eq!(fixture.scene.drain.discarded(), u64::from(discard));
        assert_eq!(
            fixture.finish.as_ref().unwrap().at_q_coverage_failures,
            usize::from(discard),
            "the actual at-Q report must declare the injected loss"
        );
        let summary = fixture.scene.real.lane.semantic_summary();
        assert_eq!(
            summary.stop_quiescence,
            crate::inventory_semantics::SemanticStopQuiescence::Quiesced
        );
        assert_eq!(
            summary.final_drain,
            Some(expected_drain),
            "discard={discard}"
        );
    }
}

#[test]
fn joint_finish_refusal_certifies_no_drain() {
    // The certification fires only on proof: a finish that refuses
    // before completing leaves the lane's drain unproven (no
    // fabricated settlement).
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("drain prefix", None);
    fixture.enable_finish_fixture(vec![]);
    fixture.begin_finish().unwrap();
    fixture
        .machine
        .inject_finish_site_for_test(crate::inventory_semantics::FinishSite::ValidateOwner);
    assert!(fixture.poll_finish(1).is_err());
    let summary = fixture.scene.real.lane.semantic_summary();
    assert_eq!(
        summary.stop_quiescence,
        crate::inventory_semantics::SemanticStopQuiescence::NotRequested
    );
    assert_eq!(summary.final_drain, None);
}

#[test]
fn joint_finish_live_branch_mismatch_certifies_no_drain() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    // A genuine completion presented where no live capture can match it
    // refuses on the live branch of `complete_collected_finish` (a shell
    // lane installs no substituted I/O, so the test branch cannot take
    // it) before any certification: a mismatched finish never records
    // final_drain. The doorstep injection also leaves the fixture lane
    // itself unproven.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("drain prefix", None);
    fixture.enable_finish_fixture(vec![]);
    fixture.begin_finish().unwrap();
    fixture
        .machine
        .inject_finish_site_for_test(crate::inventory_semantics::FinishSite::CompleteFinish);
    let mut refused = false;
    for _ in 0..512 {
        match fixture.poll_finish(1) {
            Err(reason) => {
                assert_eq!(reason, SemanticRefusal::Unavailable);
                refused = true;
                break;
            }
            Ok(JointCommitProgress::Published(_)) => {
                panic!("an injected completion refusal must not publish")
            }
            Ok(JointCommitProgress::Pending) => {}
        }
    }
    assert!(refused, "the doorstep injection must surface its refusal");
    let completed = fixture
        .machine
        .retained_finish_completed_for_test()
        .expect("the refused completion stays retained");
    let q = fixture
        .machine
        .retained_finish_q_for_test()
        .expect("the refused finish retains its Q");
    let held = HeldProviders::new(1);
    let mut other =
        AttestedSemanticLane::start(held.subset, &Scope::System, BackendSelection::Auto).unwrap();
    assert!(
        !other.is_live(),
        "the shell lane owns no live capture to match"
    );
    other.mark_collected_finish_requested();
    assert_eq!(
        other.complete_collected_finish(completed, q),
        Err(SemanticRefusal::Unavailable),
        "a completion no live capture owns refuses"
    );
    let summary = other.semantic_summary();
    assert_eq!(
        summary.stop_quiescence,
        crate::inventory_semantics::SemanticStopQuiescence::NotRequested
    );
    assert_eq!(summary.final_drain, None);
    let fixture_summary = fixture.scene.real.lane.semantic_summary();
    assert_eq!(
        fixture_summary.stop_quiescence,
        crate::inventory_semantics::SemanticStopQuiescence::NotRequested
    );
    assert_eq!(fixture_summary.final_drain, None);
}
