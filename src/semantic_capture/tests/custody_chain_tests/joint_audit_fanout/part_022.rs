
/// The linked-stream void with colliding retained H8 entries is resumable
/// in Running mode: at most 64 leaf units per credit (INV-2), holding
/// the fenced void and deferring collection until cleanup completes.
/// Drives one Running credit at a time, checks multi-credit progress,
/// the loss disclosure, preserved Model siblings and single refunds.
/// See the Finish twin for the Running-to-Finish handoff with a live
/// cursor.
#[test]
fn joint_machine_idle_void_with_colliding_h8_is_resumable_one_credit_at_a_time() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let prime_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let prime_charged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .charged_bytes();
    let prime_census = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .census();
    let prime_h8_bytes = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .h8_bytes_for_test();
    let pool_before_bulk = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    // 512 sequential H8 ordinals collide across the 1,024 key buckets
    // (259 predecessor visits on top of the 4,096 slot visits), forcing
    // multi-credit cleanup at 64 units per credit. High ordinals avoid
    // the prime calls' small tickets. Models are separate surviving
    // siblings in their own operations.
    const BULK: u64 = 512;
    const H8_BASE: u64 = 500_000;
    const MODEL_BASE: u64 = 600_000;
    const H8_BYTES: u64 = 10;
    const MODEL_BYTES: u64 = 20;
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let ledger = coordinator.joint_capture_mut().ledger_mut();
        ledger.prepare_capacity().unwrap();
        for ordinal in 0..BULK {
            ledger.charge_h8open(H8_BASE + ordinal, H8_BYTES).unwrap();
        }
        for token in 0..BULK {
            ledger
                .charge_model(MODEL_BASE + token, MODEL_BYTES)
                .unwrap();
        }
    }
    let bulk_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(
        bulk_roles[1],
        prime_roles[1] + BULK as usize,
        "the bulk H8 entries are retained"
    );
    assert_eq!(
        bulk_roles[2],
        prime_roles[2] + BULK as usize,
        "the bulk Model siblings are retained"
    );
    let bulk_charged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .charged_bytes();
    assert_eq!(
        bulk_charged,
        prime_charged + BULK * H8_BYTES + BULK * MODEL_BYTES,
        "bulk charges add their exact bytes"
    );
    let bulk_census = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .census();
    assert_eq!(
        bulk_census,
        prime_census + 2 * BULK as usize,
        "each bulk charge mints its own operation"
    );
    let pool_after_bulk = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    assert_eq!(
        pool_after_bulk,
        pool_before_bulk
            + BULK as usize * (H8_BYTES as usize + OWNED_ALLOCATION_PADDING)
            + BULK as usize * (MODEL_BYTES as usize + OWNED_ALLOCATION_PADDING),
        "each bulk membership prepays its exact pool lease"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 99);
    let initial_h8 = bulk_roles[1];
    assert!(
        initial_h8 >= BULK as usize,
        "the void has colliding H8 work to do: {initial_h8}"
    );
    let mut void_started = false;
    let mut saw_partial = false;
    let mut void_done_charged = None;
    let mut void_done_pool = None;
    let mut void_done_roles = None;
    let mut published = false;
    for _ in 0..1_024 {
        let h8 = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[1];
        if h8 < initial_h8 {
            void_started = true;
        }
        // Only pre-completion H8 counts as void progress: post-void
        // quanta recharge new H8 after the void empties it.
        if void_started && void_done_charged.is_none() && h8 > 0 && h8 < initial_h8 {
            saw_partial = true;
        }
        // Capture the exact post-void ledger the moment H8 empties,
        // before the next credit collects the post-void call.
        if void_started && h8 == 0 && void_done_charged.is_none() {
            let ledger = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger();
            void_done_charged = Some(ledger.charged_bytes());
            void_done_roles = Some(ledger.roles_for_test());
            void_done_pool = Some(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .semantic_resource_snapshot()
                    .charged_bytes,
            );
        }
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!(
                "the resumable void must not refuse: {reason:?} phase={:?} snapshot={:?}",
                fixture.machine.latched_phase_label(),
                fixture.machine.diagnostic_snapshot_for_test(),
            ),
        }
        let after = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[1];
        if void_started && void_done_charged.is_none() && after > 0 && after < initial_h8 {
            saw_partial = true;
        }
        if void_started && after == 0 && void_done_charged.is_none() {
            let ledger = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger();
            void_done_charged = Some(ledger.charged_bytes());
            void_done_roles = Some(ledger.roles_for_test());
            void_done_pool = Some(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .semantic_resource_snapshot()
                    .charged_bytes,
            );
        }
    }
    assert!(void_started, "the broken stream must void its H8");
    assert!(
        saw_partial,
        "the void must progress over multiple one-credit steps, not finish in one: initial_h8={initial_h8}"
    );
    assert!(published, "the post-void frame publishes");
    let done_roles = void_done_roles.expect("the void emptied H8 before publishing");
    assert_eq!(done_roles[1], 0, "the void removed every H8 membership");
    assert_eq!(
        done_roles[2],
        prime_roles[2] + BULK as usize,
        "the void preserved every Model sibling"
    );
    let done_charged = void_done_charged.unwrap();
    assert_eq!(
        done_charged,
        bulk_charged - prime_h8_bytes - BULK * H8_BYTES,
        "one refund per removed H8 membership"
    );
    // The pool is shared with births, H0 and discovery, so the machine
    // pins exact ledger bytes above and exact bulk prepay before the
    // void; the ledger unit neighbor pins each removed lease's exact
    // pool refund for the shared release path.
    let _ = (void_done_pool, prime_roles, pool_after_bulk);
    // Siblings stay live: a surviving Model re-charge refuses while a
    // freed H8 ordinal and a fresh Model token both succeed.
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let ledger = coordinator.joint_capture_mut().ledger_mut();
        assert!(
            ledger.charge_model(MODEL_BASE, MODEL_BYTES).is_err(),
            "the surviving Model sibling is still present"
        );
        assert!(
            ledger.charge_model(700_000, MODEL_BYTES).is_ok(),
            "the table has room: the refusal above is presence, not Full"
        );
        ledger.release_model(700_000);
        assert!(
            ledger.charge_h8open(H8_BASE, H8_BYTES).is_ok(),
            "the freed H8 ordinal is reusable"
        );
        ledger.release_h8open(H8_BASE);
    }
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
            "joint_void_ingest_break_loss_history_loss".to_string()
        )),
        "the resumable void still discloses its fenced loss: {gaps:?}"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// The Finish twin of the Running bulk void: begins Finish with the
/// sweep cursor pending, holds the fenced unpublished failure and
/// unchanged Raw cursor and Q across intermediate polls, then
/// publishes exactly once with the named gap after the completed
/// sweep. Covers a second stop refusal after the cursor yields with
/// its observable loss and single custody outcome.
#[test]
fn joint_machine_finish_void_with_colliding_h8_holds_fence_across_handoff() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let prime_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let prime_charged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .charged_bytes();
    let prime_h8_bytes = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .h8_bytes_for_test();
    const BULK: u64 = 512;
    const H8_BASE: u64 = 500_000;
    const MODEL_BASE: u64 = 600_000;
    const H8_BYTES: u64 = 10;
    const MODEL_BYTES: u64 = 20;
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let ledger = coordinator.joint_capture_mut().ledger_mut();
        ledger.prepare_capacity().unwrap();
        for ordinal in 0..BULK {
            ledger.charge_h8open(H8_BASE + ordinal, H8_BYTES).unwrap();
        }
        for token in 0..BULK {
            ledger
                .charge_model(MODEL_BASE + token, MODEL_BYTES)
                .unwrap();
        }
    }
    let bulk_charged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .charged_bytes();
    assert_eq!(
        bulk_charged,
        prime_charged + BULK * H8_BYTES + BULK * MODEL_BYTES,
        "bulk charges add their exact bytes"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 99);
    let initial_h8 = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test()[1];
    assert!(initial_h8 >= BULK as usize, "bulk void work pending");
    let mut saw_partial = false;
    for _ in 0..8 {
        fixture
            .service(1)
            .expect("partial Running sweep never refuses");
        let h8 = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[1];
        if h8 < initial_h8 && h8 > 0 {
            saw_partial = true;
            break;
        }
    }
    assert!(saw_partial, "Running leaves its sweep cursor pending");
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .void_cleanup_pending(),
        "the fenced failure waits unpublished across the handoff"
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
        "nothing publishes before the sweep completes"
    );
    assert!(
        fixture.machine.retained_raw_for_test().is_none(),
        "Running defers collection while its sweep owns work"
    );
    fixture.enable_finish_fixture(Vec::new());
    fixture
        .begin_finish()
        .expect("Finish begins with live cursor");
    assert_eq!(
        fixture.begin_finish(),
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable),
        "a second stop refuses while the cursor stays pending"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .void_cleanup_pending(),
        "the refused second stop keeps the fenced sweep"
    );
    let mut q_addr = None;
    let mut saw_finish_partial = false;
    let mut published_receipt = None;
    for _ in 0..512 {
        let phase = fixture.machine.diagnostic_snapshot_for_test().0;
        let is_void = phase == "Voiding" || phase == "VoidingStaged";
        if is_void {
            saw_finish_partial = true;
            if phase == "Voiding" {
                assert!(
                    fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .joint_capture()
                        .void_cleanup_pending(),
                    "the sweep holds its fenced failure unpublished"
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
                    "nothing publishes before the sweep completes"
                );
            } else {
                assert!(
                    !fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .joint_capture()
                        .void_cleanup_pending(),
                    "the sweep completed before disposal"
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
                    "disposal retains the published fenced failure"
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
                    !gaps.contains(&(
                        "Joint key operations unavailable; retained S1".to_string(),
                        "joint_void_ingest_break_loss_history_loss".to_string()
                    )),
                    "the gap discloses after disposal, not during: {gaps:?}"
                );
            }
            assert!(
                fixture.machine.retained_raw_for_test().is_none(),
                "Finish defers its Raw collection until cleanup completes"
            );
            if let Some(q) = fixture.machine.retained_finish_q_for_test() {
                let addr = q as *const _ as usize;
                if let Some(kept) = q_addr {
                    assert_eq!(kept, addr, "Finish keeps its same observed Q");
                } else {
                    q_addr = Some(addr);
                }
            }
        }
        match fixture.poll_finish(1).unwrap() {
            JointCommitProgress::Published(receipt) => {
                published_receipt = Some(receipt);
                break;
            }
            JointCommitProgress::Pending => {}
        }
    }
    assert!(saw_finish_partial, "Finish drives its pending cleanup");
    let receipt = published_receipt.expect("the Finish publishes once");
    let _ = receipt;
    assert!(
        fixture.scene.real.lane.is_finished(),
        "the Finish completes its lane"
    );
    let done_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(done_roles[1], 0, "Finish removes every bulk member");
    assert_eq!(
        done_roles[2],
        prime_roles[2] + BULK as usize,
        "Finish preserves every Model sibling"
    );
    let done_charged = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .charged_bytes();
    assert_eq!(
        done_charged,
        bulk_charged - prime_h8_bytes - BULK * H8_BYTES,
        "one refund per removed member through Finish"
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
    let void_gaps = gaps
        .iter()
        .filter(|(subject, reason)| {
            subject == "Joint key operations unavailable; retained S1"
                && reason == "joint_void_ingest_break_loss_history_loss"
        })
        .count();
    assert_eq!(void_gaps, 1, "exactly one fenced loss disclosure: {gaps:?}");
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// The void's own slot with the raw slot occupied: after the first break
/// ends the bound feed, the bound caller's next call is admitted S1-only
/// and its journal original is refused into the audit frame's raw slot.
/// A second break's void still rides the next frame in its own slot —
/// never left pending — and the pre-break key use keeps its lost join.
/// S1 joins both follow-up calls.
#[test]
fn joint_machine_second_break_void_delivers_with_s1only_raw_occupied() {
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
    // First break: the void takes the free raw slot and ends the feed,
    // so the next call stages S1-only.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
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
    fixture.published_labeled("first-void", None);
    assert_eq!(
        join_lost(&fixture),
        1,
        "the first void ends the pre-break key use"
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
        "the first audit frame took the void"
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
        "the pre-break key never resumes Joint"
    );
    // Second break: the driver's call re-syncs the stream; the marked
    // call is pushed only after the re-sync so its journal BEGIN is
    // ingested (a BEGIN collected while broken is refused) and stages
    // S1-only into the same frame that takes the second void.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    let mut resynced_second = false;
    for _ in 0..64 {
        fixture
            .service(1)
            .expect("the second follow-up collect never refuses");
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        if !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()) {
            resynced_second = true;
            break;
        }
    }
    assert!(
        resynced_second,
        "the second collect re-syncs the linked stream"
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
        "the second void awaits its audit frame"
    );
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let before: u64 = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|record| record.api_returns)
        .sum();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 5);
    fixture.published_labeled("second-void-with-s1only", None);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision + 1,
        "one publication takes the second void"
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
        "the audit frame took the second void despite the occupied raw slot"
    );
    assert_eq!(
        join_lost(&fixture),
        1,
        "the pre-break key use keeps its lost join"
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
        "no new Joint feed is born from the S1-only calls"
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
        before + 2,
        "S1 joins both follow-up calls"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}
