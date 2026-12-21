
/// Keyrows T1 fix3 B1 twin: a void carried into an H3Pending frame
/// still delivers before the frame retires. The pending
/// continuation must not take a void-carrying frame while any
/// consumer the void affects is undisposed (the void is taken
/// once: retiring early drops its fence and its invalidations with
/// it), and the fenced failure closes the feed on its fence
/// instead of holding for a completeness the void already denied.
/// Pre-fix the deferral retires the frame early with the void
/// silently dropped (no fence recorded, the pre-break joins stay
/// open); post-fix the void delivers first and the frame retires
/// fenced with the pre-break joins lost.
#[test]
fn joint_pending_frame_delivers_carried_void_before_retiring() {
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::{ObjectEffect, ObjectGap, SessionEnd, SessionState};
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    // Open per-key use on both feeds: a clean sealed quantum leaves
    // each feed's session live with its join open.
    fixture.push_two("C_SignInit", 2);
    let clean = fixture.audited(2, 2, &BirthFault);
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        let mut clean = clean;
        clean.bind_targets(&ports).unwrap();
        fixture.finish_bounded_batch(clean, false);
    }
    let join_lost = |fixture: &CanonicalFanoutScene| {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .keyuse_for_test()
            .evidence()
            .join_lost
    };
    assert_eq!(join_lost(&fixture), 0, "the pre-break key use is open");
    let live: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project()
        .sessions
        .iter()
        .filter(|session| session.state == SessionState::Live)
        .map(|session| session.id)
        .collect();
    assert_eq!(live.len(), 2, "each feed holds one live session");
    // The idle break: the production void, riding the next audit.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .void_ingest_break(),
        Ok(true),
        "the broken stream voids"
    );
    let pending = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .pending_void_for_test()
        .expect("the void awaits its audit frame");
    assert_eq!(pending.gap, JournalGap::IngestBreakLoss);
    assert!(pending.fence.is_some(), "the void carries a fence");
    for session in &live {
        assert!(
            pending.effects.effects.iter().any(|effect| {
                matches!(
                    effect,
                    ObjectEffect::SessionEnded {
                        session: ended,
                        end: SessionEnd::Uncertain(ObjectGap::OutcomeLost),
                    } if ended == session
                )
            }),
            "the void keeps the pre-break session's Uncertain(OutcomeLost) end"
        );
    }
    // The follow-up carries complete calls plus a call H0 cannot
    // admit yet (failed cookie): its audit rides the void while H3
    // still awaits the unadmitted call below the watermark.
    let _child_c = OwnedStoppedChild::new();
    let c = _child_c.id();
    let c_image = ImageIdentity {
        task_cookie: 73,
        exec_id: 0,
    };
    fixture.scene.real.bind(c, c_image, 0);
    fixture.push_two("C_SignInit", 3);
    fixture.scene.push(c, 0, "C_SignInit", 1);
    let mut raw = fixture.scene.collect_with_fault(&BirthFault);
    let first = {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        io.script.fail_cookie = Some(c_image.task_cookie);
        let first = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(
            first.calls().count(),
            2,
            "both complete calls tick; the failed call waits"
        );
        assert!(
            first.awaiting_floor().is_some(),
            "the unadmitted call holds the H3 floor"
        );
        first
    };
    // The failed call admits on a retry of the same raw and moves
    // to the lane stash: the retry clears the raw's H0-pending
    // flag for ingestion, and the stash owns the floor the staged
    // batch still reports for the continuation.
    {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *h0;
        io.script.fail_cookie = None;
        let mut completed = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(
            completed.calls().count(),
            1,
            "the retry admits the waiting call"
        );
        assert_eq!(
            completed.awaiting_floor(),
            None,
            "nothing else pends behind it"
        );
        assert_eq!(stash_refresh_report(stash, &mut completed).1, 0);
        assert!(
            stash.min_outcome_position().is_some(),
            "the admitted call waits in the lane stash"
        );
    }
    let first = SemanticBatch::from_tick_report(
        fixture.scene.real.lane.domain(),
        first,
        Vec::new(),
        now_ns(),
    )
    .unwrap();
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        coordinator.stage_semantic_batch(first);
        coordinator
            .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
            .unwrap();
        assert_eq!(
            coordinator
                .prepared_semantic_batch()
                .unwrap()
                .admissions()
                .count(),
            2,
            "the two admitted calls prepare; the failed call waits"
        );
    }
    let ingested = raw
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
        .unwrap_or_else(|(_, reason)| panic!("same original ingestion: {reason:?}"));
    assert_eq!(
        claim_and_finish(&mut fixture.scene, &ingested).len(),
        2,
        "the two admitted calls claim"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let mut frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    let gaps: Vec<_> = frame
        .original_failures_for_test()
        .map(|failure| failure.gap)
        .collect();
    assert_eq!(
        gaps,
        vec![JournalGap::IngestBreakLoss, JournalGap::H3Pending],
        "the follow-up audit rides the void with H3 pending: {gaps:?}"
    );
    assert!(
        matches!(
            frame.audit_for_test().h3_for_test(),
            crate::semantics_objects::journal::H3DispositionEvidence::Clean {
                pending_floor: Some(_),
                ..
            }
        ),
        "the pending audit still awaits its H3 floor"
    );
    let fence = frame
        .original_failures_for_test()
        .find(|failure| failure.gap == JournalGap::IngestBreakLoss)
        .expect("the void rides the frame")
        .fence;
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
    // The continuation waits for the carried void's consumers:
    // retiring now would drop the void (taken once) with its fence
    // and its invalidations.
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::LocalPending),
            "a void-carrying frame never retires before its void delivers"
        );
    }
    // Deliver the void to both consumers: each feed closes on the
    // fence and the open joins retire.
    for _ in 0..64 {
        if fixture
            .feeds()
            .iter()
            .all(|feed| feed.staged == 0 && (feed.fallback || feed.degraded))
        {
            break;
        }
        fixture.deliver_one_work(&mut frame);
    }
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.staged == 0 && (feed.fallback || feed.degraded)),
        "the fenced failure closes every feed instead of holding: {:?}",
        fixture.feeds()
    );
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        // Every consumer is already LossDelivered (none Future),
        // so the continuation completes rather than awaiting input;
        // the commit path retires on either.
        assert_eq!(
            frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::Complete),
            "the void's consumers disposed, the pending frame retires"
        );
        let (retained, reason) = frame
            .finish_frame(&mut ports)
            .err()
            .expect("generic finish has no continuation authority");
        assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
        frame = retained;
        frame
            .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .unwrap_or_else(|(_, reason)| {
                panic!("the disposed pending frame must retire: {reason:?}")
            });
    }
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_none(),
        "the follow-up audit frame took the void"
    );
    assert_eq!(
        join_lost(&fixture),
        2,
        "the carried void's invalidations reached key-use before the frame retired"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.feed.segment_fence_for_test().is_some()),
        "every feed records the carried void's fence"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.feed.segment_fence_for_test() == fence),
        "every feed records the carried void's own fence"
    );
}

/// Keyrows N1 twin: a Joint feed holds a staged call across a pending
/// frame whose floor is stash-owned (capture floors block ingestion;
/// the machine expires them pre-audit), then an idle break happens.
/// The idle drop disposes the stranded staging as counted history,
/// and the stashed pre-void outcome loses its H8 to the void while
/// its wire is already consumed. Claiming must route that orphaned
/// admission to plain S1 with a counted named gap instead of
/// latching `Claiming` and removing the whole semantic lane; the
/// post-void call then claims and publishes, and the lane keeps
/// publishing later calls. See the idle-site comment.
#[test]
fn joint_machine_stashed_pre_void_call_reduces_to_s1_and_lane_continues() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    // The pending quantum: a complete call plus a call H0 cannot
    // admit yet. The admitted call stages at commit; the frame
    // retires through the pending continuation with it intact.
    let _child_c = OwnedStoppedChild::new();
    let c = _child_c.id();
    let c_image = ImageIdentity {
        task_cookie: 73,
        exec_id: 0,
    };
    let orphan_caller = fixture.scene.real.bind(c, c_image, 0);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.scene.push(c, 0, "C_SignInit", 1);
    let mut raw = fixture.scene.collect_with_fault(&BirthFault);
    let first = {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        io.script.fail_cookie = Some(c_image.task_cookie);
        let first = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(
            first.calls().count(),
            1,
            "the complete call ticks; the failed call waits"
        );
        assert!(
            first.awaiting_floor().is_some(),
            "the unadmitted call holds the H3 floor"
        );
        first
    };
    // The failed call admits on a retry and moves to the lane
    // stash, so the post-void quantum resolves it instead of
    // pending again.
    {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *h0;
        io.script.fail_cookie = None;
        let mut completed = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(
            completed.calls().count(),
            1,
            "the retry admits the waiting call"
        );
        assert_eq!(
            completed.awaiting_floor(),
            None,
            "nothing else pends behind it"
        );
        assert_eq!(stash_refresh_report(stash, &mut completed).1, 0);
        assert!(
            stash.min_outcome_position().is_some(),
            "the admitted call waits in the lane stash"
        );
    }
    let first = SemanticBatch::from_tick_report(
        fixture.scene.real.lane.domain(),
        first,
        Vec::new(),
        now_ns(),
    )
    .unwrap();
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        coordinator.stage_semantic_batch(first);
        coordinator
            .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
            .unwrap();
        assert_eq!(
            coordinator
                .prepared_semantic_batch()
                .unwrap()
                .admissions()
                .count(),
            1,
            "the admitted call prepares; the failed call waits"
        );
    }
    // Negative control for the voided-claim route: before any void,
    // the retained original keeps the admission claimable, so the
    // predicate stays false.
    let pre_void_admission = fixture
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .admission_voided(&pre_void_admission),
        "no void has wiped a retained original before the break"
    );
    let grant = fixture
        .machine
        .retained_drain_grant_for_test()
        .expect("prime bound the drain grant");
    let ingested = raw
        .ingest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.scene.producers,
            grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("same original ingestion: {reason:?}"));
    assert_eq!(
        claim_and_finish(&mut fixture.scene, &ingested).len(),
        1,
        "the admitted call claims"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let attached = fixture.scene.attached.as_ref().unwrap();
    let mut frame = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_ingested_quantum(ingested, &fixture.scene.producers, attached, &BirthFault)
        .unwrap_or_else(|(_, reason)| panic!("actual finished audit: {reason:?}"));
    let gaps: Vec<_> = frame
        .original_failures_for_test()
        .map(|failure| failure.gap)
        .collect();
    assert_eq!(
        gaps,
        vec![JournalGap::H3Pending],
        "the quantum audits pending with no void aboard: {gaps:?}"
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
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::AwaitFutureInput),
            "the clean pending frame retires through the continuation"
        );
        let (retained, reason) = frame
            .finish_frame(&mut ports)
            .err()
            .expect("generic finish has no continuation authority");
        assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
        frame = retained;
        frame
            .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .unwrap_or_else(|(_, reason)| {
                panic!("the clean pending frame must retire: {reason:?}")
            });
    }
    let stranded: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| {
            (
                record.feed.staged_len(),
                record.feed.mode(),
                record.feed.segment_fence_for_test(),
            )
        })
        .collect();
    assert_eq!(
        stranded.len(),
        1,
        "one Joint feed holds the pending quantum's call"
    );
    assert!(
        stranded[0].0 == 1 && stranded[0].1 == FeedMode::Joint && stranded[0].2.is_none(),
        "the admitted call stays staged on its Joint feed: {stranded:?}"
    );
    // The idle break: the machine's own idle tick voids the lane
    // (disposing the stranded staging) and the post-void quantum
    // carries the orphaned stash outcome plus a fresh call. The
    // orphan's H8 was voided, so claiming must retain it as plain
    // S1 with a counted gap instead of latching the whole lane.
    let disposed_before = fixture.disposed_total();
    let api_before = fixture.api_returns_total();
    let edge_calls_before = fixture.edge_calls_total();
    let direct_fallback_before = fixture.direct_fallback_total();
    let reduced_before: u64 = fixture.reduced().iter().sum();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!(
                "the post-void quantum stopped the lane at {reason:?} ({:?}, staging {:?}); the voided pre-void claim must be retained as plain S1",
                fixture.machine.latched_phase_label(),
                fixture.machine.staging_detail_for_test(),
            ),
        }
    }
    assert!(
        published,
        "the post-void quantum publishes with the orphaned stash retained as S1"
    );
    assert!(
        fixture.machine.disposition_reason().is_none()
            && fixture.machine.latched_phase_label().is_none(),
        "the lane never latches: {:?} / {:?}",
        fixture.machine.disposition_reason(),
        fixture.machine.latched_phase_label()
    );
    // The pre-void batch's own admitted call lost its collected original
    // to the idle void too, so the predicate reports it as voided. That
    // call was already claimed and reduced; it is not the stashed orphan
    // the post-void claim routed to plain S1. The orphan's route is
    // pinned by the published post-void quantum and its counted S1
    // reduction above and below.
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .admission_voided(&pre_void_admission),
        "the idle void also fenced the already-claimed call's original"
    );
    // The route is scoped to this journal's own producers and domain: a
    // same-shaped admission from another native domain is never this
    // void's claim, even with `voided_through` already raised here.
    let mut foreign = JointScene::new(1);
    let foreign_pid = std::process::id();
    foreign.bind(
        foreign_pid,
        ImageIdentity {
            task_cookie: 74,
            exec_id: 0,
        },
        &[0],
    );
    foreign.push(foreign_pid, 0, "C_SignInit", 9);
    let foreign_raw = foreign.prepare(1);
    let foreign_admission = foreign
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("the foreign lane admits one call")
        .clone();
    let _ = foreign.ingest(foreign_raw);
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .admission_voided(&foreign_admission),
        "another native domain's admission is not this void's claim"
    );
    // Both calls were applied: the orphaned pre-void call as plain
    // S1 (its observed return is kept) and the fresh post-void call
    // on its feed.
    assert_eq!(
        fixture.api_returns_total(),
        api_before + 2,
        "the orphaned call is kept as plain S1 and the post-void call is delivered"
    );
    assert_eq!(
        fixture.edge_calls_total(),
        edge_calls_before + 2,
        "both calls reach their S1 reducers: the orphan direct and the post-void call at the fallback replay"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_fallback_before + 1,
        "the orphan is counted once as a call reduced S1-direct without Joint evidence"
    );
    // The post-void call still stages on the Joint feed and replays
    // when the pending void closes its segment; the plain S1 orphan
    // never enters Joint staging (it adds a new S1-only record).
    assert_eq!(
        fixture.reduced().iter().sum::<u64>(),
        reduced_before + 1,
        "the post-void call replays once when the void rides"
    );
    // The idle drop still disposed the stranded staging as counted
    // history, and the void rode the published frame, closing the
    // feed's segment at its fence.
    let stranded_after: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| {
            (
                record.feed.staged_len(),
                record.feed.mode(),
                record.feed.segment_fence_for_test(),
            )
        })
        .collect();
    assert!(
        stranded_after.iter().all(|feed| feed.0 == 0),
        "no feed keeps staged calls after the publish: {stranded_after:?}"
    );
    assert_eq!(
        fixture.disposed_total(),
        disposed_before + 1,
        "the idle drop counts the stranded call as disposed history"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_none(),
        "the void rode the post-void frame"
    );
    assert_eq!(
        stranded_after
            .iter()
            .filter(|feed| feed.1 == FeedMode::S1Only && feed.2.is_some())
            .count(),
        1,
        "the void closed exactly the Joint feed's segment at its fence: {stranded_after:?}"
    );
    // The lost per-key detail is one counted, named gap for the
    // orphan's caller, not a stopped view and not a void mislabel. The
    // reduction stages it during apply, so it is published by the next
    // pass (read from the staged rows here).
    let registry = fixture.scene.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    let retained: Vec<_> = registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| gap.reason == "joint_void_stashed_claim_history_loss")
        .chain(
            staged
                .iter()
                .filter(|gap| gap.reason == "joint_void_stashed_claim_history_loss")
                .map(|gap| (gap, &1u64)),
        )
        .collect();
    assert_eq!(
        retained.len(),
        1,
        "one counted gap names the retained call: {:?}",
        registry
            .gaps()
            .iter()
            .map(|gap| (gap.caller, &gap.subject, &gap.reason))
            .collect::<Vec<_>>()
    );
    let (gap, repeats) = retained[0];
    assert_eq!(
        gap.subject, "Joint key operations unavailable; retained S1",
        "the gap keeps the Joint-unavailable subject"
    );
    assert_eq!(
        gap.caller,
        Some(orphan_caller),
        "the gap names the orphan's caller"
    );
    assert_eq!(*repeats, 1, "one retained call, counted once");
    // The lane keeps running: a later call still applies and
    // publishes after the void.
    let api_after_publish = fixture.api_returns_total();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    let mut published_again = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published_again = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!("the lane stopped after the void: {reason:?}"),
        }
    }
    assert!(
        published_again,
        "the semantic lane keeps publishing after the void"
    );
    assert_eq!(
        fixture.api_returns_total(),
        api_after_publish + 1,
        "the later call still applies"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}
