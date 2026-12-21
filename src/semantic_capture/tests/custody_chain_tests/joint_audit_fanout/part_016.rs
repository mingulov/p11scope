
/// Scope-round instrumentation twin: an audit void that ends Joint feeds
/// counts once per void, however many feeds it ends; a later void that
/// ends no Joint feed (every feed already degraded) counts no new ending.
/// The first void lands through the seal-time re-read (baseline pinned,
/// audit clean, cell moved); the second lands through the chain check.
#[test]
fn joint_audit_void_ending_joint_feeds_counts_once_per_void() {
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let mut frame = Some(original);
    let fault = FrameFault::clean();
    fault.epoch.set(1);
    let old_revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.complete_publication(&mut frame, &fault, old_revision);
    assert_eq!(
        fixture.feeds().len(),
        2,
        "two feeds behind one provider once committed"
    );
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(diagnosis.void_audit, 0, "the seal-time move absorbs");
    assert_eq!(
        diagnosis.audit_fault_absorbed_reread, 1,
        "the seal-path re-read absorbs as reread"
    );
    assert_eq!(
        diagnosis.voids_ended_joint_feed, 0,
        "the absorb ends no Joint feed"
    );
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| !feed.degraded && !feed.fallback),
        "the absorb leaves every Joint feed clean"
    );
    // Second round on the same fixture: regress the cell below the
    // absorbed pin, so the move denies the absorb and voids. The
    // finisher below is ingress-agnostic: it drives any
    // failure-carrying frame (here an ingested collection void)
    // through delivery to completion. The call reuses an endpoint the
    // fixture was built with, at a fresh sequence.
    fixture.push_two("C_SignInit", 2);
    fault.epoch.set(0);
    let round = fixture.audited(2, 2, &fault);
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(diagnosis.void_audit, 1, "the regressed move voids");
    assert_eq!(
        diagnosis.audit_fault_changed_chain, 1,
        "the regressed move counts as chain"
    );
    assert_eq!(
        diagnosis.audit_fault_changed_reread, 0,
        "no reread void; the seal-time move absorbed"
    );
    assert_eq!(
        diagnosis.voids_ended_joint_feed, 1,
        "one void ending two Joint feeds counts one ending"
    );
    // Third scene: a broad but fenceless ending (fault saturation stops
    // the adapter without voiding) ends Joint feeds yet counts no
    // void-ended feed — only fenced failures are voids.
    let (mut saturated, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let mut frame = Some(original);
    let stuck = FrameFault::clean();
    stuck.epoch.set(u64::from(u32::MAX) + 1);
    let old_revision = saturated
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    saturated.complete_publication(&mut frame, &stuck, old_revision);
    let diagnosis = saturated
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(
        (diagnosis.void_audit, diagnosis.voids_ended_joint_feed),
        (0, 0),
        "saturation ends feeds without voiding or counting one"
    );
    assert!(
        saturated.feeds().iter().all(|feed| feed.degraded),
        "the saturation ended every Joint feed"
    );
}

/// Scope-round feed-ended twin for the resource void: a
/// resource-refused collection void ends Joint feeds and counts
/// once per void, like the FaultChanged twin. A genuine duplicate
/// START for an unclaimed image refuses collection resources
/// without adding an H0 call or tainting a claimed feed; the audit
/// voids as ResourceUnavailable (HistoryLoss after the
/// original-audit upgrade) and the shared delivery path counts it.
#[test]
fn joint_audit_resource_void_ending_joint_feeds_counts_once() {
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        2,
        "two Joint feeds from the clean first publication"
    );
    // An unclaimed image: bound for encoding, never admitted, so its
    // duplicate STARTs refuse resources without tainting a claim.
    let fresh = OwnedStoppedChild::new();
    fixture.scene.real.bind(
        fresh.id(),
        ImageIdentity {
            task_cookie: 75,
            exec_id: 0,
        },
        0,
    );
    let (dup, _) = fixture.scene.encoded(fresh.id(), 0, "C_SignInit", 1);
    fixture.scene.drain.source_mut().push_record(dup.to_vec());
    fixture.scene.drain.source_mut().push_record(dup.to_vec());
    fixture.push_two("C_SignInit", 2);
    let round = fixture.audited(2, 2, &BirthFault);
    assert!(
        round.audit_for_test().resource_refused_for_test(),
        "the duplicate START refused collection resources"
    );
    let gaps: Vec<_> = round
        .original_failures_for_test()
        .map(|failure| failure.gap)
        .collect();
    assert_eq!(
        gaps,
        vec![JournalGap::ResourceUnavailable],
        "the refused collection voids as resource-only: {gaps:?}"
    );
    finish_disposed_negative_frame(&mut fixture, round, &BirthFault);
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(diagnosis.void_audit, 1, "the refused collection voids once");
    assert_eq!(
        diagnosis.audit_resource_unavailable, 1,
        "the void counts in the resource bucket"
    );
    assert_eq!(
        diagnosis.voids_ended_joint_feed, 1,
        "one resource void ending two Joint feeds counts one ending"
    );
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.degraded && !feed.fallback),
        "the resource void ends every Joint feed degraded, never fallen back"
    );
}

/// Idle-feed fence twin: a Joint feed with nothing staged, hit by a
/// resumable audit void through a real frame, records the void's
/// fence at its empty-staging close (the production site, not the
/// test-only seam); the next clean-point call stays S1-only and
/// discloses one deferral per feed. A mutant recording no fence
/// here fails the fence assert below.
#[test]
fn joint_audit_void_on_idle_feed_records_fence_and_defers_next_call() {
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        2,
        "two Joint feeds from the clean first publication"
    );
    let fences_modes_staged = |fixture: &CanonicalFanoutScene| {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| {
                (
                    record.feed.segment_fence_for_test(),
                    record.feed.mode(),
                    record.feed.staged_len(),
                    record.feed.reduced(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert!(
        fences_modes_staged(&fixture)
            .iter()
            .all(
                |(_, mode, staged, _)| *mode == crate::semantics_key_use::FeedMode::Joint
                    && *staged == 0
            ),
        "both feeds are Joint and idle before the void: {:?}",
        fences_modes_staged(&fixture)
    );
    // An unclaimed image: bound for encoding, never admitted, so its
    // duplicate STARTs refuse resources without staging an H0 call —
    // the audit voids as ResourceUnavailable (HistoryLoss after the
    // original-audit upgrade) onto idle feeds.
    let fresh = OwnedStoppedChild::new();
    fixture.scene.real.bind(
        fresh.id(),
        ImageIdentity {
            task_cookie: 76,
            exec_id: 0,
        },
        0,
    );
    let (dup, _) = fixture.scene.encoded(fresh.id(), 0, "C_SignInit", 1);
    fixture.scene.drain.source_mut().push_record(dup.to_vec());
    fixture.scene.drain.source_mut().push_record(dup.to_vec());
    let round = fixture.audited(0, 0, &BirthFault);
    assert!(
        round.audit_for_test().resource_refused_for_test(),
        "the duplicate START refused collection resources"
    );
    let gaps: Vec<_> = round
        .original_failures_for_test()
        .map(|failure| failure.gap)
        .collect();
    assert_eq!(
        gaps,
        vec![JournalGap::ResourceUnavailable],
        "the refused collection voids as resource-only: {gaps:?}"
    );
    let fence = round
        .original_failures_for_test()
        .find(|failure| failure.gap == JournalGap::ResourceUnavailable)
        .expect("the resource void rides the frame")
        .fence;
    assert!(fence.is_some(), "the audit void carries a fence");
    finish_disposed_negative_frame(&mut fixture, round, &BirthFault);
    let after = fences_modes_staged(&fixture);
    assert!(
        after.iter().all(|(recorded, mode, _, _)| *recorded == fence
            && *mode == crate::semantics_key_use::FeedMode::S1Only),
        "every idle feed records the void's fence at its close: {after:?} vs {fence:?}"
    );
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(diagnosis.void_audit, 1, "the refused collection voids once");
    assert_eq!(
        diagnosis.audit_resource_unavailable, 1,
        "the void counts in the resource bucket"
    );
    assert_eq!(
        diagnosis.voids_ended_joint_feed, 1,
        "one void ending two idle Joint feeds counts one ending"
    );
    // The next clean-point calls stay S1-only: below-fence receipts
    // never resume, and each feed discloses its deferral exactly
    // once (ResourceUnavailable is resumable, so the wait is real).
    let reduced_before: Vec<u64> = after.iter().map(|(_, _, _, reduced)| *reduced).collect();
    fixture.push_two("C_SignInit", 2);
    let round = fixture.audited(2, 2, &BirthFault);
    finish_disposed_negative_frame(&mut fixture, round, &BirthFault);
    // Gaps stage at commit and apply at the next one, so a third
    // round flushes the probes' deferrals into the published set.
    fixture.push_two("C_SignInit", 3);
    let round = fixture.audited(2, 2, &BirthFault);
    finish_disposed_negative_frame(&mut fixture, round, &BirthFault);
    let probed = fences_modes_staged(&fixture);
    assert!(
        probed
            .iter()
            .all(|(_, mode, _, _)| *mode == crate::semantics_key_use::FeedMode::S1Only),
        "no resume onto the below-fence receipts: {probed:?}"
    );
    assert_eq!(
        probed
            .iter()
            .map(|(_, _, _, reduced)| *reduced)
            .collect::<Vec<_>>(),
        reduced_before,
        "the probes replay nothing"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let deferrals: Vec<(usize, u64)> = registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .enumerate()
        .filter(|(_, (gap, _))| gap.reason == "joint_resume_deferred_below_fence")
        .map(|(at, (_, repeats))| (at, *repeats))
        .collect();
    assert_eq!(
        deferrals.len(),
        2,
        "one deferral per feed, however many probes refuse: {:?}",
        registry.gaps()
    );
    assert!(
        deferrals.iter().all(|(_, repeats)| *repeats == 1),
        "each feed discloses its deferral exactly once: {deferrals:?}"
    );
}

/// Scope-round drain twin: each audit void discloses one counted scope
/// gap for its sub-cause (`joint_void_<subcause>_history_loss`), like
/// ingest-break voids do — staged exactly once by the voiding
/// completion, scope-wide (the next apply publishes it; the I2 twin
/// proves staged gaps publish end to end). A forward move absorbs
/// with no gap; the regressed second round voids and discloses it.
#[test]
fn joint_audit_void_discloses_counted_subcause_gap() {
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let mut frame = Some(original);
    let fault = FrameFault::clean();
    fault.epoch.set(1);
    let old_revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.complete_publication(&mut frame, &fault, old_revision);
    let staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test();
    assert!(
        staged
            .iter()
            .all(|gap| gap.reason != "joint_void_fault_changed_history_loss"),
        "the absorbed move stages no void gap: {staged:?}"
    );
    // Second round: regress the cell below the absorbed pin, so the
    // move denies the absorb and voids, disclosing its gap once.
    fixture.push_two("C_SignInit", 2);
    fault.epoch.set(0);
    let round = fixture.audited(2, 2, &fault);
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .disclose_audit_void_gaps();
    let staged = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test();
    let disclosed: Vec<_> = staged
        .iter()
        .filter(|gap| gap.reason == "joint_void_fault_changed_history_loss")
        .collect();
    assert_eq!(
        disclosed.len(),
        1,
        "the voiding completion stages its sub-cause gap exactly once: {staged:?}"
    );
    assert_eq!(
        disclosed[0].subject, "Joint key operations unavailable; retained S1",
        "the void gap shares the Joint-unavailable subject"
    );
    assert!(
        disclosed[0].caller.is_none(),
        "the void gap is scope-wide, not per process"
    );
}

/// Scope-round fence twin: the first move absorbs and fences nothing;
/// the regressed second round voids and fences every feed; a void that
/// lands on an already-S1Only feed records its fence too (running
/// maximum) — the third void raises every feed's recorded fence even
/// though no feed ever left S1Only.
#[test]
fn joint_s1only_feed_records_later_void_fence() {
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let mut frame = Some(original);
    let fault = FrameFault::clean();
    fault.epoch.set(1);
    let old_revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.complete_publication(&mut frame, &fault, old_revision);
    let fences = |fixture: &CanonicalFanoutScene| {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.segment_fence_for_test())
            .collect::<Vec<_>>()
    };
    let first = fences(&fixture);
    assert_eq!(first.len(), 2, "two feeds behind one provider");
    assert!(
        first.iter().all(|fence| fence.is_none()),
        "the absorbed move fenced no feed: {first:?}"
    );
    fixture.push_two("C_SignInit", 2);
    fault.epoch.set(0);
    let round = fixture.audited(2, 2, &fault);
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    let second = fences(&fixture);
    assert!(
        second.iter().all(|fence| fence.is_some()),
        "the regressed void fenced every feed: {second:?}"
    );
    fixture.push_two("C_SignInit", 3);
    let round = fixture.audited(2, 2, &fault);
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    let third = fences(&fixture);
    assert!(
        third
            .iter()
            .zip(second.iter())
            .all(|(later, earlier)| later > earlier),
        "the S1Only void raises every recorded fence: {second:?} -> {third:?}"
    );
}

/// Deferral-scope twin: a below-fence resume refusal on a
/// non-resumable segment (FaultChanged) discloses no deferral — only
/// a resumable ending waits for re-selection. The I2 twin proves the
/// same shape discloses after a resumable void, so silence here is
/// the scope gate, not a shape that never resumes.
#[test]
fn joint_nonresumable_void_records_no_below_fence_deferral() {
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let mut frame = Some(original);
    let fault = FrameFault::clean();
    fault.epoch.set(1);
    let old_revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.complete_publication(&mut frame, &fault, old_revision);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        2,
        "the absorbed move ends no Joint feed"
    );
    // A loss close never fences through the fallback hook: no
    // fallback fence and no fallback-fence gap.
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .fallback_fence_count_for_test(),
        0,
        "the FaultChanged loss close records no fallback fence"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_gaps_for_test()
            .iter()
            .all(|gap| gap.subject
                != crate::semantics_objects::journal::joint_audit::FALLBACK_FENCED_SUBJECT),
        "a loss close names no fallback fence"
    );
    // Second round: regress below the absorbed pin so the move voids;
    // clean-point calls refuse below the fence on a segment that can
    // never resume. A third round flushes anything the second round's
    // commit staged into the published set, so silence below is the
    // scope gate, not an unapplied staging.
    fixture.push_two("C_SignInit", 2);
    fault.epoch.set(0);
    let round = fixture.audited(2, 2, &fault);
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    fixture.push_two("C_SignInit", 3);
    let round = fixture.audited(2, 2, &fault);
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feeds(),
        0,
        "no resume onto the non-resumable below-fence segment"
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
        "the refused segment stands below a recorded fence"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.reason != "joint_resume_deferred_below_fence"),
        "a never-resumable ending discloses no deferral: {:?}",
        fixture.scene.real.scene.coordinator.registry().gaps()
    );
}

/// The ingest-break void fences every pre-break key's history: its live
/// sessions end Uncertain(OutcomeLost), its objects retire, its bootstrap
/// voids. Those effects are the void's own original failure; they ride
/// the next audit frame as its raw failure (never dropped), so the
/// pre-break key's consumer sees its session end. S1 still joins the
/// follow-up call.
#[test]
fn joint_machine_break_void_carries_pre_break_session_ends() {
    use crate::semantics_objects::{ObjectEffect, ObjectGap, SessionEnd, SessionState};
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("pre-break-use", None);
    let join_lost = |fixture: &MachineScene| {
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
    assert_eq!(live.len(), 1, "the primed key holds one live session");
    // A non-contiguous cut breaks the linked stream while ingesting:
    // no raw disposal, so the pre-break session is still Live when the
    // Idle tick voids the lane.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    let before: u64 = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|record| record.api_returns)
        .sum();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    let mut carried = None;
    let mut resynced = false;
    for _ in 0..64 {
        fixture
            .service(1)
            .expect("the follow-up collect never refuses");
        let owner = fixture.scene.real.scene.coordinator.joint_capture();
        if carried.is_none()
            && let Some(failure) = owner.pending_void_for_test()
        {
            carried = Some(failure.effects.effects.iter().any(|effect| {
                matches!(
                    effect,
                    ObjectEffect::SessionEnded {
                        session,
                        end: SessionEnd::Uncertain(ObjectGap::OutcomeLost),
                    } if *session == live[0]
                )
            }));
        }
        let adapter = owner.adapter();
        if !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()) {
            resynced = true;
            break;
        }
    }
    assert!(resynced, "the follow-up collect re-syncs the linked stream");
    assert_eq!(
        carried,
        Some(true),
        "the void keeps the pre-break session's Uncertain(OutcomeLost) end for the next frame"
    );
    fixture.published_labeled("linked-break-followup", None);
    assert_eq!(
        join_lost(&fixture),
        1,
        "the published per-key view loses the pre-break key use's join"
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
        "the follow-up audit frame took the void's failure as its raw failure"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum::<u64>(),
        before + 1,
        "S1 joins the follow-up call"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}
