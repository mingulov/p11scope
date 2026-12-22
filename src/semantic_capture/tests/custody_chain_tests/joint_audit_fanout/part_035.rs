
/// A resource-room deferral accumulates the whole batch into the
/// loss window as capacity pressure: every delayed offer counts,
/// and the stop flush names the outage with its exact flow count.
#[test]
fn joint_loss_window_resource_deferral_accumulates_capacity() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.pose_joint_loss_window_for_test(
        0,
        1,
        &["joint_birth_predecessor_first".to_string()],
    );
    coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a deferred pass decides before any consume"),
        )
        .expect("a pressured pass defers");
    assert_eq!(result.installed, 0, "a deferred pass installs nothing");
    assert_eq!(
        result.reoffers.len(),
        1,
        "the pressured batch re-offers its birth"
    );
    assert!(
        result
            .reoffers
            .iter()
            .all(|reoffer| reoffer.caller.is_none()),
        "a batch-wide re-offer names no caller"
    );
    let (passes, refused) = coordinator.joint_loss_window_pending_for_test();
    assert_eq!(passes, 2, "the deferral is one more pass");
    assert!(refused > 1, "the batch delayed its offers: {refused}");
    assert_eq!(
        staged_deferred_losses(coordinator),
        ["joint_birth_deferred_resource_capacity: 1 calls of 1 processes"],
        "the delay keeps its counted gap"
    );
    assert!(
        coordinator.disclose_settled_aggregates_for_final(),
        "the stop flush stages the trailing outage"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one stop row: {windows:?}");
    assert!(
        windows[0].contains("predecessor_Capacity"),
        "resource pressure rows as Capacity: {}",
        windows[0]
    );
    assert!(
        windows[0].contains(&format!("n={refused}")),
        "the stop row keeps the exact flow count: {}",
        windows[0]
    );
    assert!(
        !coordinator.disclose_settled_aggregates_for_final(),
        "a second stop flush stages nothing"
    );
}

/// A per-key registration deferral accumulates through the
/// normal tail as capacity pressure: killing the instance limit
/// fails the key's reservation (not the batch-wide plan), so the
/// re-offer names its caller and the tail observes the pass.
#[test]
fn joint_loss_window_per_key_deferral_accumulates_capacity() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.pose_joint_loss_window_for_test(
        0,
        1,
        &["joint_birth_predecessor_first".to_string()],
    );
    coordinator.registry_mut().reference_instance_limit(0);
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a deferred pass decides before any consume"),
        )
        .expect("a pressured pass defers");
    assert_eq!(result.installed, 0, "a deferred pass installs nothing");
    assert_eq!(
        result.reoffers.len(),
        1,
        "the pressured batch re-offers its birth"
    );
    assert!(
        result.reoffers[0].caller.is_some(),
        "a per-key re-offer names its caller"
    );
    let (passes, refused) = coordinator.joint_loss_window_pending_for_test();
    assert_eq!(passes, 2, "the deferral is one more pass");
    assert!(refused > 1, "the batch delayed its offers: {refused}");
    assert_eq!(
        staged_deferred_losses(coordinator),
        ["joint_birth_deferred_registration_Capacity"],
        "the delay keeps its counted gap"
    );
    assert!(
        coordinator.disclose_settled_aggregates_for_final(),
        "the stop flush stages the trailing outage"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one stop row: {windows:?}");
    assert!(
        windows[0].contains("predecessor_Capacity"),
        "registration pressure rows as Capacity: {}",
        windows[0]
    );
    assert!(
        windows[0].contains(&format!("n={refused}")),
        "the stop row keeps the exact flow count: {}",
        windows[0]
    );
}

/// A batch-wide transient plan failure accumulates the whole
/// batch into the loss window: room that passes the early
/// association reserve but fails the plan's storage reserve fails
/// the plan with Storage, and the exit defers (caller-less
/// re-offers) instead of refusing final. Staged volume makes the
/// plan's reserve exceed the early one; the room boundary is
/// bisected, not hardcoded, so the byte math stays free to move.
#[test]
fn joint_loss_window_registration_storage_deferral_accumulates() {
    use crate::attach::BirthObservationRefusal;
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_semantics::RetainedJointBirths;
    // Stage bulk without births, so the plan's reserve (over
    // staged rows) exceeds the early reserve (over birth-bearing
    // offers) and a room band fails exactly the plan.
    fn stage_bulk<Source: crate::discovery::caller_registry::ProcessSource>(
        coordinator: &mut crate::discovery::engine::inventory_coordinator::InventoryCoordinator<
            Source,
        >,
    ) {
        let (key, caller) = {
            let batch = coordinator.prepared_semantic_batch().unwrap();
            let input = batch.admissions().next().expect("one admission");
            (input.instance_key_for_test(), input.journal_binding().3)
        };
        for _ in 0..40 {
            coordinator
                .registry_mut()
                .note_instance(AdmittedInstance::scripted(key.clone(), caller));
        }
    }
    // The deferred gap (if any) for one room value on a fresh
    // scene. A non-panicking consume keeps the far side of the
    // boundary on the normal tail.
    let probe = |room: usize| -> String {
        let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
        let coordinator = &mut scene.real.scene.coordinator;
        stage_bulk(coordinator);
        coordinator
            .registry()
            .clamp_semantic_resource_room_for_test(room);
        let mut births = RetainedJointBirths::new();
        coordinator
            .decide_joint_births(
                &ingested,
                &scene.producers,
                &mut births,
                |_, _, _, _, _, _| Err(BirthObservationRefusal::Stopped),
            )
            .expect("every room decides");
        staged_deferred_losses(coordinator)
            .into_iter()
            .next()
            .unwrap_or_default()
    };
    assert_eq!(
        probe(0),
        "joint_birth_deferred_resource_capacity: 1 calls of 1 processes",
        "no room fails the early reserve"
    );
    assert!(
        probe(1 << 20).is_empty(),
        "ample room reaches the normal tail"
    );
    // Bisect the first room past the early reserve: the plan's
    // own reserve must fail there with Storage.
    let (mut lo, mut hi) = (0usize, 1usize << 20);
    assert_eq!(probe(lo), "joint_birth_deferred_resource_capacity: 1 calls of 1 processes");
    assert!(probe(hi).is_empty());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if probe(mid) == "joint_birth_deferred_resource_capacity: 1 calls of 1 processes" {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    assert_eq!(
        probe(hi),
        "joint_birth_deferred_registration_Storage: 1 calls of 1 processes",
        "the first room past the early reserve fails the plan"
    );
    // The twin proper: that boundary room drives the exit against
    // a pending outage, and the stop flush names it Storage-bred
    // Capacity with the exact flow count.
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.pose_joint_loss_window_for_test(
        0,
        1,
        &["joint_birth_predecessor_first".to_string()],
    );
    stage_bulk(coordinator);
    coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(hi);
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a deferred pass decides before any consume"),
        )
        .expect("a pressured pass defers");
    assert_eq!(result.installed, 0, "a deferred pass installs nothing");
    assert!(
        !result.reoffers.is_empty(),
        "the pressured batch re-offers its births"
    );
    assert!(
        result
            .reoffers
            .iter()
            .all(|reoffer| reoffer.caller.is_none()),
        "a batch-wide re-offer names no caller"
    );
    let (passes, refused) = coordinator.joint_loss_window_pending_for_test();
    assert_eq!(passes, 2, "the deferral is one more pass");
    assert!(refused > 1, "the batch delayed its offers: {refused}");
    assert!(
        coordinator.disclose_settled_aggregates_for_final(),
        "the stop flush stages the trailing outage"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one stop row: {windows:?}");
    assert!(
        windows[0].contains("predecessor_Capacity"),
        "Storage pressure rows as Capacity: {}",
        windows[0]
    );
    assert!(
        windows[0].contains(&format!("n={refused}")),
        "the stop row keeps the exact flow count: {}",
        windows[0]
    );
}

/// A final registration refusal accumulates the whole batch into
/// the loss window with its exact flow count: the batch-wide
/// verdict refuses every offer, not just the one staled grant.
#[test]
fn joint_loss_window_registration_refusal_accumulates_final_count() {
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::BirthKind;
    let (mut scene, ingested, attached, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    // Stale one grant's origin past the staged window, so the plan
    // reads a final SubjectMismatch instead of building.
    let key = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("the prepared batch carries an admission")
        .instance_key_for_test();
    let proof = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .map(|(_, result)| *result)
        .next()
        .expect("one claim")
        .expect("claim ok");
    let receipt =
        BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, attached.generation());
    assert!(
        coordinator
            .registry_mut()
            .install_joint_receipt(key.clone(), receipt),
        "the stale grant installs"
    );
    assert!(
        coordinator
            .registry_mut()
            .pose_joint_grant_stale_origin_for_test(&key, usize::MAX),
        "the grant's origin goes stale past staged"
    );
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a refused pass decides before any consume"),
        )
        .expect("a final refusal still decides");
    assert_eq!(result.installed, 0, "a refused pass installs nothing");
    assert!(
        result.reoffers.is_empty(),
        "a final refusal re-offers nothing"
    );
    assert_eq!(
        staged_birth_refusals(coordinator),
        ["joint_birth_registration_SubjectMismatch: 1 calls of 1 processes"],
        "the verdict keeps its counted gap"
    );
    let (passes, refused) = coordinator.joint_loss_window_pending_for_test();
    assert_eq!(passes, 1, "the refusal is one pass");
    assert!(refused > 0, "the verdict counts every offer");
    assert!(
        coordinator.disclose_settled_aggregates_for_final(),
        "the stop flush stages the trailing outage"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one stop row: {windows:?}");
    assert!(
        windows[0].contains("other") && windows[0].contains(&format!("n={refused}")),
        "the stop row keeps the exact flow count: {}",
        windows[0]
    );
}

/// An all-duplicate batch-wide deferral delays nothing, so its
/// pass only flushes: no delay gap, no accumulation, and a
/// pending outage rows exactly as it stood.
#[test]
fn joint_loss_window_duplicate_deferral_flushes_without_delay() {
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::BirthKind;
    let (mut scene, ingested, attached, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.pose_joint_loss_window_for_test(
        0,
        1,
        &["joint_birth_predecessor_first".to_string()],
    );
    // Hold the feed Joint (mirrors the joint arm of the deferral
    // twin above), so the pressured batch finds only duplicates.
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    let (key, caller) = {
        let batch = coordinator.prepared_semantic_batch().unwrap();
        let input = batch.admissions().next().expect("one admission");
        (input.instance_key_for_test(), input.journal_binding().3)
    };
    let proof = {
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .claims()
            .map(|(_, result)| *result)
            .next()
            .expect("one claim")
            .expect("claim ok")
    };
    let receipt =
        BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, attached.generation());
    assert!(
        coordinator
            .registry_mut()
            .install_joint_receipt(key.clone(), receipt),
        "the grant installs"
    );
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key, caller));
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a deferred pass decides before any consume"),
        )
        .expect("a pressured pass defers");
    assert_eq!(result.installed, 0, "a deferred pass installs nothing");
    assert!(result.reoffers.is_empty(), "duplicates re-offer nothing");
    assert!(
        staged_deferred_losses(coordinator).is_empty(),
        "a delay of nothing discloses nothing"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (0, 0),
        "the duplicate pass flushed without accumulating"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one flush row: {windows:?}");
    assert!(
        windows[0].contains("predecessor") && windows[0].contains("n=1"),
        "the flush keeps the outage as it stood: {}",
        windows[0]
    );
}

/// D2 structural exit: a refused Births preparation terminates
/// the batch (fail closed) instead of retaining it — the twin
/// drives Phase::Births itself through the machine, never
/// prepare twice by hand. A stale claim cursor faults the
/// staged batch; the Births service accounts it once as a
/// typed, counted terminal row, marks it decided, and advances
/// past Births (Ok, never Unavailable: no latch, no retry).
/// The restored batch then publishes, and a second quantum
/// publishes normally, proving the lane continues.
#[test]
fn joint_machine_births_refusal_terminates_and_advances() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    // Drive to the Births step with a staged prepared batch.
    for _ in 0..512 {
        if fixture.machine.diagnostic_snapshot_for_test().0 == "Births" {
            break;
        }
        fixture.service(1).expect("pre-Births services advance");
    }
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Births",
        "reached the Births step"
    );
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let batch = coordinator
        .prepared_semantic_batch()
        .expect("a batch is staged at the Births step");
    let expected = batch
        .current_receipts()
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .count();
    assert!(expected > 0, "non-vacuous: the staged batch bears births");
    let len = batch.entry_count();
    let (passes_before, refused_before) = coordinator.joint_loss_window_pending_for_test();
    let prior = coordinator
        .pose_prepared_claim_cursor_for_test(len + 1)
        .expect("a prepared batch is pending");
    // The Births service terminals the faulted batch: Ok, never
    // Unavailable (pre-D2 this retained Births on refusal).
    fixture
        .service(1)
        .expect("D2: Births terminals, never retains");
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Staging",
        "the machine advanced past Births"
    );
    // One typed, counted terminal row; the batch marked decided.
    let coordinator = &fixture.scene.real.scene.coordinator;
    let staged: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth unavailable; retained S1")
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        staged
            .iter()
            .any(|reason| reason.starts_with("joint_birth_terminal_Admission")),
        "the terminal gap row names the refusal: {staged:?}"
    );
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(true),
        "the terminal batch is marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (passes_before + 1, refused_before + expected as u64),
        "the terminal pass accumulated exactly once"
    );
    // Restore the staged cursor so downstream staging sees the
    // batch the machine staged; the quantum publishes, and a
    // second quantum publishes normally (no latch).
    let prior_cursor = fixture
        .scene
        .real
        .scene
        .coordinator
        .pose_prepared_claim_cursor_for_test(prior)
        .expect("the batch is still pending");
    assert_eq!(prior_cursor, len + 1, "restored the faulted cursor");
    fixture.published_labeled("d2-terminal-restored", None);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 3);
    fixture.published_labeled("d2-post-terminal", None);
}

/// D2 owner rule: a batch that is not this lane's refuses through
/// the wrapper untouched — the refusal re-raises (so the machine
/// retains Births as before), the batch is never marked decided,
/// and no loss row or window charge lands. Only preparation's
/// pre-existing funnel note stands, counting every formed offer
/// exactly. The consume closure never runs.
#[test]
fn joint_births_foreign_batch_retains_untouched() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "non-vacuous: the batch carries birth offers");
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.pose_joint_loss_window_for_test(
        0,
        2,
        &[
            "joint_birth_predecessor_first".to_string(),
            "joint_birth_registration_Capacity".to_string(),
        ],
    );
    let gaps_before = coordinator.registry().staged_scope_gaps_for_test().len();
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        NativeDomainId::mint(),
        crate::events::EventsDomain::test_standin(0xc011),
    );
    let mut births = RetainedJointBirths::new();
    let refused = coordinator
        .decide_joint_births(&ingested, &foreign, &mut births, |_, _, _, _, _, _| {
            panic!("a refused pass decides before any consume")
        })
        .err()
        .expect("a foreign batch re-raises");
    assert_eq!(
        refused,
        crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::ForeignCapture,
        "the owner refusal reaches the machine (retain), never a terminal row"
    );
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(false),
        "a foreign batch is never marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (1, 2),
        "the refused pass preserves the posed outage"
    );
    assert!(
        staged_window_losses(coordinator).is_empty(),
        "the refused pass rows nothing"
    );
    assert_eq!(
        coordinator.registry().staged_scope_gaps_for_test().len(),
        gaps_before,
        "no gap stages for another lane's batch"
    );
    assert_eq!(
        coordinator.joint_birth_funnel().prepare_owner,
        formed,
        "only the funnel notes the drop, exactly"
    );
}

/// A foreign error pass preserves the posed outage, and the retry
/// with the lane's producers decides it: the retry accounts exactly
/// one pass over the preserved outage and counts every refused
/// offer, marks the batch decided, and rows nothing before the
/// window cadence (pass 2 of 60).
#[test]
fn joint_births_foreign_error_then_deciding_retry_accounts_once() {
    use crate::attach::BirthObservationRefusal;
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "non-vacuous: the batch carries birth offers");
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.pose_joint_loss_window_for_test(
        0,
        2,
        &[
            "joint_birth_predecessor_first".to_string(),
            "joint_birth_registration_Capacity".to_string(),
        ],
    );
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        NativeDomainId::mint(),
        crate::events::EventsDomain::test_standin(0xc011),
    );
    let mut births = RetainedJointBirths::new();
    coordinator
        .decide_joint_births(&ingested, &foreign, &mut births, |_, _, _, _, _, _| {
            panic!("a refused pass decides before any consume")
        })
        .err()
        .expect("a foreign batch refuses");
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (1, 2),
        "the error pass preserves the outage"
    );
    assert!(
        staged_window_losses(coordinator).is_empty(),
        "the error pass rows nothing"
    );
    // The retry decides the same batch with the lane's producers:
    // every birth refuses at the native consume, so the deciding
    // pass accumulates exactly one more pass over the outage.
    let mut retry = RetainedJointBirths::new();
    coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut retry,
            |_, _, _, _, _, _| Err(BirthObservationRefusal::Stopped),
        )
        .expect("the retry decides");
    let (passes, refused) = coordinator.joint_loss_window_pending_for_test();
    assert_eq!(passes, 2, "error plus retry is one accounted pass");
    assert_eq!(
        refused,
        2 + formed,
        "the deciding pass counted every refused offer"
    );
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(true),
        "the retry marks the batch decided"
    );
    assert!(
        staged_window_losses(coordinator).is_empty(),
        "pass 2 owes no window row before the cadence"
    );
}

/// A batch that fails the entry preamble terminalizes through the
/// wrapper: one typed counted row naming the variant, the batch
/// marked decided, and the pass accumulated exactly once.
#[test]
fn joint_births_preamble_refusal_terminalizes_through_wrapper() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    let expected = coordinator
        .prepared_semantic_batch()
        .expect("a batch is staged")
        .current_receipts()
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .count();
    assert!(expected > 0, "non-vacuous: the batch bears births");
    coordinator.misalign_next_prepared_ordinal_for_test();
    let (passes_before, refused_before) = coordinator.joint_loss_window_pending_for_test();
    let mut births = RetainedJointBirths::new();
    let disposition = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a refused pass decides before any consume"),
        )
        .expect("the wrapper terminalizes a preamble refusal");
    let pass = disposition.pass.expect("a terminal pass accounts");
    assert_eq!(pass.installed, 0, "nothing installs on refusal");
    assert_eq!(
        pass.refused, expected,
        "the terminal pass counts birth-bearing receipts"
    );
    assert_eq!(
        pass.causes,
        vec!["joint_birth_terminal_Admission".to_string()],
        "the terminal cause names the refusal variant"
    );
    let staged: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth unavailable; retained S1")
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        staged
            .iter()
            .any(|reason| reason.starts_with("joint_birth_terminal_Admission")),
        "the terminal gap row names the refusal: {staged:?}"
    );
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(true),
        "the terminal batch is marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (passes_before + 1, refused_before + expected as u64),
        "the terminal pass accumulated exactly once"
    );
}

/// A batch with a duplicated (image, router) association refuses at
/// the duplicate gate and terminalizes through the wrapper: the
/// funnel names the gate, one typed row names the variant, and the
/// pass accumulates exactly once. The trigger needs two receipts
/// sharing one instance, which no fixture poses, so the gate arm is
/// forced and everything downstream pins.
#[test]
fn joint_births_duplicate_refusal_terminalizes_through_wrapper() {
    use crate::discovery::engine::inventory_coordinator::semantics::ForcePrepareRefusal;
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "non-vacuous: the batch carries birth offers");
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.force_prepare_refusal_for_test(ForcePrepareRefusal::Duplicate);
    let expected = coordinator
        .prepared_semantic_batch()
        .expect("a batch is staged")
        .current_receipts()
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .count();
    let (passes_before, refused_before) = coordinator.joint_loss_window_pending_for_test();
    let mut births = RetainedJointBirths::new();
    let disposition = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a refused pass decides before any consume"),
        )
        .expect("the wrapper terminalizes a duplicate refusal");
    let pass = disposition.pass.expect("a terminal pass accounts");
    assert_eq!(
        pass.causes,
        vec!["joint_birth_terminal_Admission".to_string()],
        "the terminal cause names the refusal variant"
    );
    assert_eq!(
        coordinator.joint_birth_funnel().prepare_duplicate,
        formed,
        "the funnel names the duplicate gate with every offer"
    );
    let staged: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth unavailable; retained S1")
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        staged
            .iter()
            .any(|reason| reason.starts_with("joint_birth_terminal_Admission")),
        "the terminal gap row names the refusal: {staged:?}"
    );
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(true),
        "the terminal batch is marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (passes_before + 1, refused_before + expected as u64),
        "the terminal pass accumulated exactly once"
    );
}

/// An overflowing instance-count sum refuses at the capacity-count
/// gate and terminalizes through the wrapper: the funnel names the
/// gate, one typed row names the Capacity variant, and the pass
/// accumulates exactly once. The trigger needs a `usize`-scale
/// sum, which no fixture poses, so the gate arm is forced and
/// everything downstream pins.
#[test]
fn joint_births_capacity_count_refusal_terminalizes_through_wrapper() {
    use crate::discovery::engine::inventory_coordinator::semantics::ForcePrepareRefusal;
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "non-vacuous: the batch carries birth offers");
    let coordinator = &mut scene.real.scene.coordinator;
    let expected = coordinator
        .prepared_semantic_batch()
        .expect("a batch is staged")
        .current_receipts()
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .count();
    coordinator.force_prepare_refusal_for_test(ForcePrepareRefusal::CapacityCount);
    let (passes_before, refused_before) = coordinator.joint_loss_window_pending_for_test();
    let mut births = RetainedJointBirths::new();
    let disposition = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a refused pass decides before any consume"),
        )
        .expect("the wrapper terminalizes a capacity refusal");
    let pass = disposition.pass.expect("a terminal pass accounts");
    assert_eq!(
        pass.causes,
        vec!["joint_birth_terminal_Capacity".to_string()],
        "the terminal cause names the refusal variant"
    );
    assert_eq!(
        coordinator.joint_birth_funnel().prepare_capacity_count,
        formed,
        "the funnel names the capacity-count gate with every offer"
    );
    let staged: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth unavailable; retained S1")
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        staged
            .iter()
            .any(|reason| reason.starts_with("joint_birth_terminal_Capacity")),
        "the terminal gap row names the refusal: {staged:?}"
    );
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(true),
        "the terminal batch is marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (passes_before + 1, refused_before + expected as u64),
        "the terminal pass accumulated exactly once"
    );
}
