
/// An overflowing association allocation refuses at the
/// capacity-bytes gate and terminalizes through the wrapper: the
/// funnel names the gate, one typed row names the Capacity variant,
/// and the pass accumulates exactly once. The trigger needs a
/// `usize`-scale allocation, which no fixture poses, so the gate
/// arm is forced and everything downstream pins.
#[test]
fn joint_births_capacity_bytes_refusal_terminalizes_through_wrapper() {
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
    coordinator.force_prepare_refusal_for_test(ForcePrepareRefusal::CapacityBytes);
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
        coordinator.joint_birth_funnel().prepare_capacity_bytes,
        formed,
        "the funnel names the capacity-bytes gate with every offer"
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

/// A Births pass with no staged batch refuses at the admission gate
/// and terminalizes with zero affected: the typed row still stages
/// (nothing lost silently), the pass accumulates, and nothing is
/// marked decided because nothing was staged.
#[test]
fn joint_births_unstaged_refusal_terminalizes_with_zero_affected() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(
        coordinator.clear_staged_semantic_batch_for_test(),
        "non-vacuous: a batch was staged, now dropped"
    );
    assert!(
        coordinator.prepared_semantic_batch().is_none(),
        "non-vacuous: no batch is staged"
    );
    let (passes_before, refused_before) = coordinator.joint_loss_window_pending_for_test();
    let mut births = RetainedJointBirths::new();
    let disposition = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a refused pass decides before any consume"),
        )
        .expect("the wrapper terminalizes an unstaged pass");
    let pass = disposition.pass.expect("a terminal pass accounts");
    assert_eq!(pass.installed, 0, "nothing installs on refusal");
    assert_eq!(pass.refused, 0, "no staged batch means zero affected");
    assert_eq!(
        pass.causes,
        vec!["joint_birth_terminal_Admission".to_string()],
        "the terminal cause names the refusal variant"
    );
    let coordinator = &scene.real.scene.coordinator;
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
        None,
        "nothing staged, nothing marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (passes_before, refused_before),
        "a zero-affected terminal observes flush-only, like a birthless pass"
    );
}

/// A batch with no birth-bearing receipts decides birthless: zero
/// accounting, the batch marked decided, the window flushed but not
/// advanced, and no window row staged. The staged receipts move out
/// through the birth-verifier handoff, leaving `current` empty.
#[test]
fn joint_births_birthless_pass_observes_flush_only() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    let taken = coordinator.take_prepared_current_for_birth_test();
    assert!(
        taken.as_ref().is_some_and(|current| !current.is_empty()),
        "non-vacuous: birth-bearing receipts were staged, now taken"
    );
    drop(taken);
    let (passes_before, refused_before) = coordinator.joint_loss_window_pending_for_test();
    let mut births = RetainedJointBirths::new();
    let disposition = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a birthless pass binds no birth"),
        )
        .expect("a birthless pass decides");
    assert_eq!(disposition.installed, 0, "nothing installs without births");
    let pass = disposition.pass.expect("a birthless pass accounts");
    assert_eq!(
        (pass.installed, pass.refused),
        (0, 0),
        "a birthless pass counts nothing"
    );
    assert!(pass.causes.is_empty(), "a birthless pass names no cause");
    assert_eq!(
        coordinator.prepared_births_decided_for_test(),
        Some(true),
        "the birthless batch is marked decided"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (passes_before, refused_before),
        "a birthless pass flushes without advancing the window"
    );
    assert!(
        staged_window_losses(coordinator).is_empty(),
        "a birthless pass stages no window row"
    );
}

/// A repeat decision on an already-decided batch is not a pass:
/// it observes nothing and rows nothing, leaving the window and
/// the staged gaps exactly as the deciding pass left them.
#[test]
fn joint_loss_window_repeat_decision_observes_nothing() {
    use crate::attach::BirthObservationRefusal;
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    let mut births = RetainedJointBirths::new();
    coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| Err(BirthObservationRefusal::Stopped),
        )
        .expect("the first decision decides");
    let pending = coordinator.joint_loss_window_pending_for_test();
    assert!(pending.0 > 0, "the deciding pass accumulated");
    let gaps = coordinator.registry().staged_scope_gaps_for_test().len();
    let mut repeat = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut repeat,
            |_, _, _, _, _, _| Err(BirthObservationRefusal::Stopped),
        )
        .expect("a repeat decision still answers");
    assert_eq!(result.installed, 0, "a repeat installs nothing");
    assert!(result.reoffers.is_empty(), "a repeat re-offers nothing");
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        pending,
        "the repeat observes nothing"
    );
    assert_eq!(
        coordinator.registry().staged_scope_gaps_for_test().len(),
        gaps,
        "the repeat rows nothing"
    );
}

/// One pass over the births of a prepared batch. `check` says, for each
/// birth looked at, whether its check is cut short or there was no time for
/// it at all; any other birth is refused for good. Returns whether births
/// are still owed and how many new observations are asked for.
fn births_pass(
    scene: &mut JointScene,
    ingested: &IngestedRaw,
    births: &mut crate::inventory_semantics::RetainedJointBirths,
    mut check: impl FnMut(u32) -> Option<bool>,
) -> (bool, usize) {
    use crate::attach::BirthObservationRefusal as Refusal;
    let result = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            ingested,
            &scene.producers,
            births,
            |offer, _, _, _, _, _| {
                let candidate = offer.candidate.as_ref().expect("undecided");
                match check(candidate.receipt.endpoint().file_slot) {
                    Some(read) => {
                        offer.read = read;
                        Err(Refusal::TakeDeadline)
                    }
                    None => Err(Refusal::RowUnreadable),
                }
            },
        )
        .unwrap();
    (result.unfinished, result.reoffers.len())
}

/// A birth check that ran out of time keeps its process and its place in the
/// batch: no new observation, no row, and the others are decided first.
#[test]
fn a_cut_birth_check_waits_in_its_batch_and_holds_up_nobody() {
    let (mut scene, ingested, _, _) = prepared_birth_originals(3, false, false);
    let mut births = crate::inventory_semantics::RetainedJointBirths::new();
    let mut seen = Vec::new();
    // The first one looked at is slow, and the pass has no time for a third.
    let first = births_pass(&mut scene, &ingested, &mut births, |slot| {
        seen.push(slot);
        [Some(true), None, Some(false)][seen.len() - 1]
    });
    assert_eq!(first, (true, 0));
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .prepared_births_decided_for_test(),
        Some(false),
        "none of the calls may move on"
    );
    let second = births_pass(&mut scene, &ingested, &mut births, |slot| {
        seen.push(slot);
        None
    });
    assert_eq!(second, (false, 0));
    assert_eq!(seen.len(), 5);
    assert_eq!(seen[3], seen[2], "the one without a check comes first");
    assert_eq!(seen[4], seen[0], "the slow one after it");
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_gaps_for_test()
            .iter()
            .all(|gap| !gap.reason.contains("TakeDeadline")),
        "a check that is repeated is no loss"
    );
}

/// A process whose checks are always cut short is given up after a fixed
/// number of them, by name and with its calls, and is not observed anew.
#[test]
fn a_birth_that_is_never_checked_in_time_ends_with_a_named_loss() {
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let mut births = crate::inventory_semantics::RetainedJointBirths::new();
    let mut checks = 0;
    for pass in 1.. {
        let result = births_pass(&mut scene, &ingested, &mut births, |_| {
            checks += 1;
            Some(true)
        });
        assert_eq!(result.1, 0, "pass {pass}: no new observation");
        if !result.0 {
            break;
        }
        assert!(pass < 100, "the checks end");
    }
    assert_eq!(checks, 8);
    let registry = scene.real.scene.coordinator.registry();
    let rows = registry.calls_without_details_for_test();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1, 1);
    assert!(rows[0].2.contains("cut short too often"), "{rows:?}");
    assert_eq!(
        registry
            .staged_gaps_for_test()
            .iter()
            .filter(|gap| gap.reason.contains("TakeDeadline"))
            .count(),
        1
    );
}

/// The stop flush rows a trailing outage exactly once: the first
/// settled-aggregate finish stages it, an empty window stages
/// nothing, and a repeat finds the window drained.
#[test]
fn joint_loss_window_stop_flush_rows_trailing_outage_once() {
    let (mut scene, _, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(
        !coordinator.disclose_settled_aggregates_for_final(),
        "an empty window stages nothing"
    );
    coordinator.pose_joint_loss_window_for_test(
        0,
        2,
        &[
            "joint_birth_predecessor_first".to_string(),
            "joint_birth_registration_Capacity".to_string(),
        ],
    );
    assert!(
        coordinator.disclose_settled_aggregates_for_final(),
        "the stop flush stages the trailing outage"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one stop row: {windows:?}");
    assert!(
        windows[0].contains("predecessor_Capacity") && windows[0].contains("n=2"),
        "the stop row keeps causes and count: {}",
        windows[0]
    );
    assert!(
        !coordinator.disclose_settled_aggregates_for_final(),
        "a repeat finds the window drained"
    );
    assert_eq!(
        staged_window_losses(coordinator).len(),
        1,
        "the repeat rows nothing"
    );
}

/// Batch-wide transient deferral re-offers a mixed multi-partition
/// receipt: file 0 is double-mapped, so one birth-bearing receipt
/// names two partitions, but only the first partition's key holds
/// a healthy Joint feed. The healthy duplicate must not swallow
/// the fresh partition's birth: the batch re-offers (image, file)
/// exactly once — deduplicated, with the counted delay gap — and
/// stages no permanent refusal.
#[test]
fn joint_birth_batch_deferral_reoffers_mixed_partition_receipt() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::BirthKind;
    use crate::semantics_objects::journal::tests::{ENTRY_NS, end_bytes};
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    scene.real.h0.0.borrow_mut().io.double_mapped.insert(0);
    let pid = std::process::id();
    let caller = scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    scene.push(pid, 0, "C_CreateObject", 1);
    // The second call joins the second mapping: its entry IP moves
    // to the double-mapped base before its END is built, exactly as
    // `encoded` shapes a `C_CreateObject` pair.
    let (mut begin, _) = scene.encoded(pid, 0, "C_CreateObject", 2);
    let second_ip = {
        let held = scene.real.h0.0.borrow();
        let (base, _, _) = held.io.scan_input(0);
        let slot = held.io.slot(0, "C_CreateObject");
        let endpoint = held.io.endpoint(slot).expect("create slot resolves");
        base + DOUBLE_MAP_STRIDE + endpoint.offset
    };
    begin[56..64].copy_from_slice(&second_ip.to_le_bytes());
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 10);
    scene.drain.source_mut().push_record(begin.to_vec());
    scene.drain.source_mut().push_record(end.to_vec());
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &[0]);
    scene.prepare_batch(batch, 2);
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let (ingested, _, _) = scene.ingest_with_grant(raw);
    let mut count = 0;
    while let Some((_, claim)) = scene
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&scene.producers, &ingested)
        .unwrap()
    {
        count += 1;
        assert!(claim.is_ok(), "both originals claim");
    }
    assert_eq!(count, 2);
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
    let coordinator = &mut scene.real.scene.coordinator;
    let inputs: Vec<_> = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .cloned()
        .collect();
    assert_eq!(inputs.len(), 2, "both calls admitted");
    let routers: Vec<_> = inputs
        .iter()
        .map(|input| input.journal_binding().2)
        .collect();
    assert_ne!(routers[0], routers[1], "the calls join distinct partitions");
    {
        let batch = coordinator.prepared_semantic_batch().unwrap();
        let receipts = batch.current_receipts();
        assert_eq!(receipts.len(), 1, "one observation carries both partitions");
        let ids = receipts[0].instances();
        assert_eq!(ids.len(), 2, "the receipt names both partitions");
        assert!(
            ids.contains(&routers[0]) && ids.contains(&routers[1]),
            "the receipt names both admitted partitions"
        );
        assert!(
            receipts[0].birth_quantum().is_some(),
            "the receipt carries a birth"
        );
    }
    let (key, caller) = (
        inputs[0].instance_key_for_test(),
        inputs[0].journal_binding().3,
    );
    let proof = {
        let proofs: Vec<_> = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .claims()
            .map(|(_, result)| *result)
            .collect();
        assert_eq!(proofs.len(), 2, "both admissions claimed");
        proofs[0].expect("first claim ok")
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
    assert_eq!(
        coordinator.registry().joint_feeds(),
        1,
        "only the first partition's feed is installed Joint"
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
            |_, _, _, _, _, _| panic!("batch-wide deferral decides before any consume"),
        )
        .unwrap();
    assert_eq!(result.installed, 0);
    assert_eq!(
        result.reoffers.len(),
        1,
        "the mixed receipt still re-offers its fresh birth"
    );
    let reoffer = &result.reoffers[0];
    assert!(
        reoffer.caller.is_none(),
        "batch-wide re-offers name no caller"
    );
    assert_eq!(reoffer.image.task_cookie, 71);
    assert_eq!(reoffer.file, 0);
    assert!(
        staged_birth_refusals(coordinator).is_empty(),
        "no permanent refusal for a deferred birth"
    );
    let deferred: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth deferred; retained S1 until re-offer")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        deferred,
        ["joint_birth_deferred_resource_capacity: 1 calls of 1 processes"],
        "only the partition without a feed loses its call"
    );
}

#[test]
fn joint_birth_queued_registrations_preserve_actual_first_slot() {
    use crate::inventory_semantics::RetainedJointBirths;
    // The actual queued registration order, rather than reverse New-removal
    // order or pending-grant count, controls the one remaining slot.
    let (mut scene, mut ingested, attached, _) = prepared_birth_originals(2, false, false);
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reference_instance_limit(1);
    let inputs = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .cloned()
        .collect::<Vec<_>>();
    let h0 = scene.real.h0.clone();
    let publisher = NativePublisher::build();
    let mut births = RetainedJointBirths::new();
    let mut native_rows = Vec::new();
    let mut attempted = 0;
    let result = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |offer, absence, input, binding, proof, adapter| {
                let candidate = offer.take();
                assert!(
                    input.collected_origin() == inputs[0].collected_origin(),
                    "an earlier queued S1 registration owns the last slot, never the later New"
                );
                attempted += 1;
                let (row, control, _) =
                    publisher.publish_stamped(&["0", "0"], attached.generation());
                let mut rows = NativeBirthRows { row, control };
                let mut owned = h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.validate_birth_candidate(io, &candidate, false)?;
                let witness = capture.finish_birth(
                    candidate, absence.as_ref(), input, binding, &attached, proof, adapter, &mut rows,
                )?;
                native_rows.push((witness.receipt().domain(), rows));
                Ok(witness)
            },
        )
        .unwrap();
    assert_eq!(result.installed, attempted);
    assert_eq!(
        attempted, 1,
        "the earliest queued registration gets its genuine birth"
    );
    assert!(
        scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .any(|receipt| receipt.endpoint().file_slot == 1 && receipt.birth.is_some()),
        "the later queued key keeps its original New on capacity refusal"
    );
    while scene
        .real
        .scene
        .coordinator
        .stage_next_prepared_admission_with_disposition(&scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(
        scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&scene.real.lane)
    );
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .is_empty(),
        "a refused actual registration cannot strand a grant"
    );
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .count(),
        1
    );
    let frame = scene
        .real
        .scene
        .coordinator
        .audit_ingested_quantum(ingested, &scene.producers, &attached, &BirthFault)
        .unwrap_or_else(|(_, reason)| panic!("queued capacity negative: {reason:?}"));
    finish_reserved_birth_frame(&mut scene, &attached, &births, &mut native_rows, frame);
    assert_eq!(scene.real.scene.coordinator.registry().joint_feeds(), 1);
    scene.assert_claims(&[]);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test()[..4],
        [0, 0, 0, 0]
    );
}

#[test]
fn joint_raw_disposition_precharges_following_audit_before_advance() {
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    use crate::semantics_objects::journal::joint_driver::{RawDisposeReason, RawDisposition};
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    let raw = fixture.scene.prepare(0);
    let identity = raw.h0_identity();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let before_model = coordinator.joint_capture().model().project();
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    let h3 = coordinator.reference_h3_audit_state();
    let (objects, sessions) = coordinator
        .joint_capture()
        .model()
        .audit_loss_record_counts();
    let keys = fixture.births.len();
    assert_eq!(keys, 2);
    let effect_capacity = (objects + sessions + 2 * keys)
        .checked_mul(2)
        .unwrap()
        .max(4);
    // This intentionally covers the previous raw-only/one-negative envelope,
    // while excluding the following actual frame and its second original.
    let one_failure = keys * std::mem::size_of::<crate::semantics_objects::ObjectDomain>()
        + OWNED_ALLOCATION_PADDING
        + effect_capacity * std::mem::size_of::<ObjectEffect>()
        + OWNED_ALLOCATION_PADDING;
    let raw_only = std::mem::size_of::<RawDisposition>() + one_failure;
    let reserve = coordinator.registry().semantic_storage_reserver();
    let snapshot = coordinator.registry().semantic_resource_snapshot();
    let hold = reserve
        .reserve(snapshot.limit_bytes - snapshot.charged_bytes - raw_only)
        .unwrap();
    let (raw, reason) = raw
        .dispose_without_ingest(
            coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::NoAdmission,
        )
        .err()
        .expect(
            "raw-only storage must not advance before its complete future audit envelope is paid",
        );
    assert!(matches!(
        reason,
        RawQuantumRefusal::Resource(_) | RawQuantumRefusal::Capacity
    ));
    assert!(raw.h0_identity() == identity);
    assert_eq!(coordinator.joint_capture().model().project(), before_model);
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert_eq!(coordinator.reference_h3_audit_state(), h3);
    drop(hold);
    let disposed = raw
        .dispose_without_ingest(
            coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("full initial allowance: {reason:?}"));
    assert!(!disposed.failure().unwrap().effects.effects.is_empty());
    coordinator.dispose_prepared_claims_s1();
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    let snapshot = coordinator.registry().semantic_resource_snapshot();
    let hold = reserve
        .reserve(snapshot.limit_bytes - snapshot.charged_bytes)
        .unwrap();
    let fault = DisposedNativeFault(fixture.scene.real.h0.clone());
    let frame = coordinator
        .audit_disposed_quantum(
            disposed,
            &fixture.scene.producers,
            &fixture.attached,
            &fault,
        )
        .unwrap_or_else(|(_, reason)| {
            panic!("unchanged model uses the SAME already-paid audit allowance: {reason:?}")
        });
    assert_eq!(coordinator.reference_h3_audit_state(), (h3.0 + 1, false));
    drop(hold);
    finish_disposed_negative_frame(&mut fixture, frame, &fault);
}
