
/// A disposed publish with a void already pending completes sanely: the
/// counted negative publishes, the feed ends with its named gaps, no
/// void is left pending, and a follow-up proves S1 continues past the
/// break. The frame twin below pins the disposed take itself: inside
/// the machine an ingested frame can also take a still-pending void,
/// so only a single-acquire frame proves which slot took it.
#[test]
fn joint_machine_disposed_publish_with_pending_void_completes() {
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
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    // No driver call: the empty loop still voids and re-syncs, and leaves
    // no leftover record behind for a pre-disposal ingested audit.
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
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_some(),
        "the void awaits the malformed publish"
    );
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.published_labeled("break-with-void-pending", None);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision + 1,
        "the break quantum publishes its counted negative"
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
        "the break ends the Joint feed"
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
        "no void is left pending across the disposed publish"
    );
    assert_eq!(
        join_lost(&fixture),
        0,
        "nothing is staged to retire: the break publish carries no S1 call"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .stream_broken_for_test()
            || fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .invalidated_for_test(),
        "the malformed disposal ran"
    );
    let gaps: Vec<(String, String)> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert!(
        gaps.contains(&(
            "semantic receipt refused".to_string(),
            "partition".to_string()
        )),
        "the malformed negative stays disclosed: {gaps:?}"
    );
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
    let mut resynced_followup = false;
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
        if !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()) {
            resynced_followup = true;
            break;
        }
    }
    assert!(
        resynced_followup,
        "the follow-up collect re-syncs past the break"
    );
    fixture.published_labeled("disposed-break-followup", None);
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
    let gaps: Vec<(String, String)> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert!(
        gaps.contains(&(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_seal_malformed_history_loss".to_string()
        )),
        "Joint ends with its named gap: {gaps:?}"
    );
    assert_eq!(
        join_lost(&fixture),
        0,
        "no delayed retirement: the void's session end had no open association"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// The disposed frame's void slot, precisely: with a pending ingest-break
/// void and an occupied raw slot, the single disposed audit takes the
/// void into its own slot ahead of the raw failure. (A disposal on an
/// invalidated lane reports the invalidation rather than the malformed
/// content, so the raw marker here is occupancy plus order, not the
/// Malformed label; only a resync — which the machine twin above
/// covers — clears the lane first.) Old code never took the void on a
/// disposed frame, so it stays pending there.
#[test]
fn joint_disposed_audit_takes_pending_void_with_raw_occupied() {
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let fault = DisposedNativeFault(fixture.scene.real.h0.clone());
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    let raw = fixture.scene.prepare(0);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .void_ingest_break()
            .expect("the idle tick voids the broken lane"),
        "the void pends before the disposed audit"
    );
    let disposed = raw
        .dispose_without_ingest(
            fixture.scene.real.scene.coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::TerminalLoss,
        )
        .unwrap_or_else(|(_, reason)| panic!("malformed raw disposal: {reason:?}"));
    assert!(
        disposed.failure().is_some(),
        "the disposed frame's raw slot is occupied"
    );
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
    let frame = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_disposed_quantum(
            disposed,
            &fixture.scene.producers,
            &fixture.attached,
            &fault,
        )
        .unwrap_or_else(|(_, reason)| panic!("disposed audit with pending void: {reason:?}"));
    let failures: Vec<_> = frame.original_failures_for_test().collect();
    assert_eq!(
        failures.len(),
        3,
        "void, raw and collected failures all ride the frame"
    );
    assert!(
        !failures[0].effects.effects.is_empty(),
        "the first slot carries the void's abandonment"
    );
    assert_eq!(
        failures[0].gap,
        JournalGap::IngestBreakLoss,
        "the void slot names the fenced loss"
    );
    assert!(
        failures[1..]
            .iter()
            .all(|failure| failure.gap == JournalGap::AdapterInvalidated),
        "disposal and collection on the invalidated lane report the invalidation"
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
        "the disposed audit took the pending void"
    );
}

/// Fence-max twin: a frame carrying the pending ingest-break void
/// plus a fenceless higher-or-equal-rank failure records the void's
/// fence on every feed — the maximum over the failures that apply —
/// not the selected failure's missing fence. Reading only the
/// selected failure would record no fence, and the void-ended feed
/// would never count. Seals never run while a void rides the frame,
/// so the fenceless failure (a saturated audit) arrives at acquire:
/// the collect runs clean, then the fault cell saturates before the
/// audit reads it.
#[test]
fn joint_frame_with_void_and_fenceless_failure_records_void_fence() {
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .void_ingest_break()
            .expect("the idle tick voids the broken lane"),
        "the void pends before the next audit"
    );
    let void_fence = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .pending_void_for_test()
        .expect("the void pends")
        .fence;
    assert!(void_fence.is_some(), "the pending void carries a fence");
    // The audited steps through commit (mirrored so the fault cell
    // saturates after the clean collect but before the audit read).
    fixture.push_two("C_SignInit", 2);
    let fault = DisposedNativeFault(fixture.scene.real.h0.clone());
    let raw = fixture.scene.collect_with_fault(&fault);
    assert_eq!(
        raw.h0_input(fixture.scene.real.lane.domain(), 64)
            .unwrap()
            .0
            .len(),
        2
    );
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    assert_eq!(fixture.scene.real.h0.0.borrow().last_calls.len(), 2);
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(batch);
    coordinator
        .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
        .unwrap();
    assert_eq!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .count(),
        2
    );
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("same original ingestion: {reason:?}"));
    assert_eq!(claim_and_finish(&mut fixture.scene, &ingested).len(), 2);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    fixture
        .scene
        .real
        .h0
        .0
        .borrow()
        .io
        .script
        .fault_cell
        .store(u64::from(u32::MAX) + 1, std::sync::atomic::Ordering::SeqCst);
    let round = acquire(&mut fixture.scene, ingested, &fixture.attached, &fault);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_none(),
        "the audit took the pending void into its own slot"
    );
    let gaps: Vec<_> = round
        .original_failures_for_test()
        .map(|failure| (failure.gap, failure.fence))
        .collect();
    assert_eq!(
        gaps,
        vec![
            (JournalGap::IngestBreakLoss, void_fence),
            (JournalGap::FaultSaturated, None),
        ],
        "the frame carries the fenced void plus the fenceless audit failure: {gaps:?}"
    );
    finish_disposed_negative_frame(&mut fixture, round, &fault);
    let fences: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| (record.feed.mode(), record.feed.segment_fence_for_test()))
        .collect();
    assert_eq!(fences.len(), 2, "two feeds behind one provider");
    assert!(
        fences.iter().all(
            |(mode, fence)| *mode == crate::semantics_key_use::FeedMode::S1Only
                && *fence == void_fence
        ),
        "every feed records the void's fence, not the selected failure's none: \
         {fences:?} vs {void_fence:?}"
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
        diagnosis.voids_ended_joint_feed, 1,
        "the fenced void ending Joint feeds counts its ending"
    );
}

/// Pending-void twin: a second ingest-break void while one still
/// pends keeps the first void's failure but raises its fence to the
/// larger (later) one, so the delivered void covers both breaks.
#[test]
fn joint_second_pending_void_keeps_larger_fence() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let consumed = |fixture: &CanonicalFanoutScene| {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .consumed_through_for_test()
    };
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .void_ingest_break()
            .expect("the first idle tick voids the broken lane"),
        "the first void pends"
    );
    let first_fence = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .pending_void_for_test()
        .expect("the first void pends")
        .fence;
    let first_effects = format!(
        "{:?}",
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .expect("the first void pends")
            .effects
    );
    // Advance consumption and re-sync without acquiring: the next
    // audit frame has not run, so the first void still pends.
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let raw = fixture.scene.collect_with_fault(&fault);
    assert_eq!(
        raw.h0_input(fixture.scene.real.lane.domain(), 64)
            .unwrap()
            .0
            .len(),
        2
    );
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    assert_eq!(fixture.scene.real.h0.0.borrow().last_calls.len(), 2);
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(batch);
    coordinator
        .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
        .unwrap();
    assert_eq!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .count(),
        2
    );
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("same original ingestion: {reason:?}"));
    assert_eq!(claim_and_finish(&mut fixture.scene, &ingested).len(), 2);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    drop(ingested);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_some(),
        "no audit frame ran, so the first void still pends"
    );
    assert!(
        consumed(&fixture) > first_fence.expect("the first void is fenced"),
        "ingest advanced consumption past the first void"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .void_ingest_break()
            .expect("the second idle tick voids the re-broken lane"),
        "the second void applies while the first still pends"
    );
    let pending = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .pending_void_for_test()
        .expect("one void still pends");
    assert_eq!(
        pending.fence,
        Some(consumed(&fixture)),
        "the pending void keeps the larger fence: first {first_fence:?}"
    );
    assert_eq!(
        format!("{:?}", pending.effects),
        first_effects,
        "the pending void keeps the first void's failure"
    );
}

/// A void the pool cannot pay for is all-or-nothing and retried: the
/// lane stays broken and un-voided (no key refused, no custody dropped)
/// while the pool is short, every Idle tick yields instead of refusing,
/// so the machine never takes the disposition gate (a Joint fault never
/// stops S1). Once the pool can pay, the next tick voids, re-syncs and
/// S1 joins the follow-up call.
#[test]
fn joint_machine_unpaid_linked_break_void_retries_until_paid() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.published_labeled("linked-break", None);
    let pending = |fixture: &MachineScene| {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        (
            adapter.stream_broken_for_test(),
            adapter.invalidated_for_test(),
        )
    };
    assert_eq!(pending(&fixture), (true, false), "the void is still due");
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
    let before = api_returns(&fixture);
    let coordinator = &fixture.scene.real.scene.coordinator;
    let bound = coordinator
        .joint_capture()
        .void_storage_bound_for_test()
        .expect("finite void bound");
    let reserve = coordinator.registry().semantic_storage_reserver();
    let snapshot = coordinator.registry().semantic_resource_snapshot();
    let room = snapshot.limit_bytes - snapshot.charged_bytes;
    assert!(room >= bound, "the pool could pay before the hold");
    let hold = reserve.reserve(room - (bound - 1)).unwrap();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    for _ in 0..16 {
        let result = fixture.service(1);
        assert_eq!(result.err(), None, "an unpaid void yields, never refuses");
        assert_eq!(pending(&fixture), (true, false), "no partial void");
    }
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the unpaid void never takes the disposition gate"
    );
    assert_eq!(api_returns(&fixture), before, "nothing joins while unpaid");
    drop(hold);
    let mut resynced = false;
    for _ in 0..64 {
        fixture
            .service(1)
            .expect("the paid void and its re-sync never refuse");
        if pending(&fixture) == (false, false) {
            resynced = true;
            break;
        }
    }
    assert!(resynced, "the retried void applies once the pool can pay");
    fixture.published_labeled("unpaid-void-followup", None);
    assert_eq!(
        api_returns(&fixture),
        before + 1,
        "S1 joins the follow-up call"
    );
}

/// The unpaid-void wait is bounded. Here nothing outside the capture
/// holds the pool: its limit sits just below the void's bound above the
/// capture's own charges (the staged custody, model and ledger state the
/// void would release). The void yields for the bounded number of Idle
/// ticks, never applies partially, then takes the named disposition path
/// instead of stalling collection indefinitely.
#[test]
fn joint_machine_unpaid_void_wait_is_bounded_by_the_lanes_own_custody() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.published_labeled("linked-break", None);
    let pending = |fixture: &MachineScene| {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        (
            adapter.stream_broken_for_test(),
            adapter.invalidated_for_test(),
        )
    };
    assert_eq!(pending(&fixture), (true, false), "the void is still due");
    let coordinator = &fixture.scene.real.scene.coordinator;
    let bound = coordinator
        .joint_capture()
        .void_storage_bound_for_test()
        .expect("finite void bound");
    let charged = coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(bound - 1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    let cap = crate::inventory_semantics::MAX_UNPAID_VOID_YIELDS as usize;
    let mut yields = 0;
    let mut refused = None;
    // A fixed window well past the bound: an unbounded wait never ends.
    for _ in 0..1024 {
        let result = fixture.service(1);
        assert_eq!(pending(&fixture), (true, false), "no partial void");
        match result {
            Ok(_) => yields += 1,
            Err(reason) => {
                refused = Some(reason);
                break;
            }
        }
    }
    assert!(
        charged
            <= fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes,
        "the capture's own charges still fill the pool"
    );
    assert_eq!(
        refused,
        Some(SemanticRefusal::Unavailable),
        "the wait ends on the named disposition path"
    );
    // Not every service reaches the Idle void tick, so the services that
    // returned Ok bound the machine's Idle yields from above only.
    assert!(
        yields >= cap,
        "{yields} services before the disposition (bound {cap} Idle yields)"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
}
