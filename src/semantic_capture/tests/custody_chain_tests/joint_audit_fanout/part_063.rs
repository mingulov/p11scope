
/// Third twin (receipt guard): a deferred re-offer for a TOUCHED but
/// RECEIPTED registered key still declines without evicting. The
/// void-ended feed keeps its Joint receipt, so re-arm retries can
/// reseed it; the touch proves the receipt — not untouched-ness —
/// protects the row. Removing the receipt arm evicts this row.
#[test]
fn joint_reoffer_declines_receipted_touched_registered_key() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("one prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let proof = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("one prepared batch")
        .claims()
        .next()
        .expect("one prepared claim")
        .1
        .expect("the claim proves");
    let receipt = crate::semantics_objects::journal::BootstrapReceipt::scripted(
        proof,
        crate::semantics_objects::journal::BirthKind::AttachObserved,
        0,
        0,
    );
    let key = input.instance_key_for_test();
    let (_, _, _, caller) = input.journal_binding();
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(
        coordinator
            .registry_mut()
            .install_joint_receipt(key.clone(), receipt),
        "the first birth installs for the new key"
    );
    coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
            key.clone(),
            caller,
        ),
    );
    coordinator.registry_mut().publish();
    // Void-end the Joint feed (keeps the receipt: reseedable), then
    // touch the row: the receipt must protect even a touched row.
    coordinator
        .registry_mut()
        .pose_void_ended_feed_for_test(&key, 1);
    coordinator.registry_mut().pose_s1_touched_for_test(&key, 1);
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a receipted registered key is never evicted"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Per-key twin: the same touched never-Joint row through the
/// diagnosed `Registration(Capacity)` path — no clamp. The birth's
/// key is already registered and can neither upgrade nor reseed,
/// so the per-key reservation refuses capacity, the birth defers
/// with a re-offer, and the stranded row evicts and re-mints.
#[test]
fn joint_reoffer_evicts_touched_key_on_registration_capacity() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let key = input.instance_key_for_test();
    let (_, _, _, caller) = input.journal_binding();
    // Apply the staged registration first (unclamped): the key is now
    // registered when the birth below refuses per-key capacity.
    scene.real.scene.coordinator.registry_mut().publish();
    // Touch the row exactly as a staged S1 call would, before any
    // birth installs: the trap needs S1 history on a never-Joint row.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Re-stage the registration unstaged, like the current quantum's
    // collection: the per-key plan matches staged registrations.
    let start = scene
        .real
        .scene
        .coordinator
        .registry()
        .begin_joint_registrations();
    scene.real.scene.coordinator.registry_mut().note_instance(
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
            key.clone(),
            caller,
        ),
    );
    scene
        .real
        .scene
        .coordinator
        .restage_prepared_registrations_for_test(start);
    // No clamp: the per-key reservation refuses for the held row.
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a capacity-refused registration refuses before New"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the capacity-refused birth re-offers its key"
    );
    assert!(
        disposition.reoffers[0].caller.is_some(),
        "the per-key re-offer carries its caller (batch-wide re-offers are caller-less)"
    );
    let deferred: Vec<String> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth deferred; retained S1 until re-offer")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        deferred,
        ["joint_birth_deferred_registration_Capacity"],
        "the deferred registration names its delay exactly once"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let unavailable_before: Vec<String> = coordinator
        .registry()
        .staged_gaps_for_test()
        .iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .map(|gap| gap.reason.clone())
        .collect();
    assert!(
        unavailable_before
            .iter()
            .any(|reason| reason.starts_with("joint_birth_capacity_held blocker=")),
        "setup named the held wall: {unavailable_before:?}"
    );
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a touched never-Joint row evicts for re-offer instead of stranding"
    );
    drop(capture);
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (1, 0, 0),
        "the armed re-offer counts as armed"
    );
    let unavailable_after: Vec<String> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        unavailable_before, unavailable_after,
        "an armed re-offer lands no final gap of its own"
    );
}

/// Carry-over twin (caller retired): a touched never-Joint row whose
/// caller retired still declines without evicting. The fresh
/// instance shares the caller's binding, so its registration
/// refuses the same way and evicting would destroy live S1
/// attribution for no recovery.
#[test]
fn joint_reoffer_declines_retired_caller_stranded_key() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let key = input.instance_key_for_test();
    let (_, _, _, caller) = input.journal_binding();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Retire the caller through the production path: the row retires
    // with it, and any fresh instance of the binding refuses.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .retire_caller(caller, "test retirement".into(), 0);
    scene.real.scene.coordinator.registry_mut().publish();
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a retired caller's row is never evicted: the fresh key inherits the refusal"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Carry-over twin (authority exhausted): a touched never-Joint row
/// under a domain authority-exhaustion loss still declines without
/// evicting. The retained exhausted negative matches the fresh key
/// too, so evicting would destroy live S1 attribution for no
/// recovery.
#[test]
fn joint_reoffer_declines_authority_exhausted_stranded_key() {
    use crate::discovery::caller_registry::instance_input::exhausted_domain;
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .instance_key_for_test();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Exhaust the domain's authority through the production loss
    // path: the row flags exhausted and the retained negative names
    // every fresh key of the domain.
    let domain = scene.real.lane.domain();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_instance_semantic_loss(exhausted_domain(domain));
    scene.real.scene.coordinator.registry_mut().publish();
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "an authority-exhausted row is never evicted: the fresh key inherits the refusal"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Carry-over twin (non-Exact negative): a touched never-Joint row
/// under an image-scope retirement still declines without
/// evicting. The retained image negative matches the fresh key
/// too, so evicting would destroy live S1 attribution for no
/// recovery.
#[test]
fn joint_reoffer_declines_image_retired_stranded_key() {
    use crate::discovery::caller_registry::instance_input::{Retirement, position, retirement};
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let key = input.instance_key_for_test();
    let (domain, image, _, _) = input.journal_binding();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Retire the image through the production path: the retained
    // image negative names every fresh key of the image.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .retire_instance(retirement(
            Retirement::Image(domain, image),
            position(domain, 1),
            crate::discovery::caller_registry::instance_input::InstanceReason::InstanceRetired,
        ));
    scene.real.scene.coordinator.registry_mut().publish();
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "an image-retired row is never evicted: the fresh key inherits the refusal"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Carry-over twin (Exact exhaustion): a touched never-Joint row
/// under an Exact-scope authority-exhaustion loss still declines
/// without evicting. The row's exhaustion flag is set only by
/// global identity exhaustion or a retained exhausted negative,
/// both of which refuse the fresh registration, so the
/// conservative decline keeps the live S1 attribution.
#[test]
fn joint_reoffer_declines_exact_exhausted_stranded_key() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let key = input.instance_key_for_test();
    let (domain, _, _, _) = input.journal_binding();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Exhaust this exact key's authority through the production
    // loss path: the row flags exhausted under an Exact negative.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_instance_semantic_loss(loss(
            Scope::Exact(key.clone()),
            position(domain, 1),
            InstanceReason::AuthorityExhausted,
        ));
    scene.real.scene.coordinator.registry_mut().publish();
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "an authority-exhausted row is never evicted: the fresh key inherits the refusal"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Exact-scope twin: a touched never-Joint row under an
/// Exact-scope retirement still evicts and re-mints. The negative
/// names the old router only, so the fresh key (fresh router)
/// registers clean and carries the birth — the non-Exact boundary
/// of the carry-over guard.
#[test]
fn joint_reoffer_evicts_exact_retired_stranded_key() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Retirement, position, retirement,
    };
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let key = input.instance_key_for_test();
    let (domain, _, _, _) = input.journal_binding();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Retire this exact key through the production path: the row
    // retires under an Exact negative the fresh router escapes.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .retire_instance(retirement(
            Retirement::Exact(key.clone()),
            position(domain, 1),
            InstanceReason::InstanceRetired,
        ));
    scene.real.scene.coordinator.registry_mut().publish();
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "an Exact-retired row evicts: the fresh router escapes the negative"
    );
    drop(capture);
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (1, 0, 0),
        "the armed re-offer counts as armed"
    );
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_gaps_for_test()
            .iter()
            .all(|gap| gap.subject != JOINT_BIRTH_UNAVAILABLE_SUBJECT),
        "an armed re-offer lands no final gap"
    );
}
