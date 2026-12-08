//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// Reason twin: an untouched registration invalidated by a barrier
/// loss (zero calls) refuses the late grant too, and the gap names
/// the loss, not calls before the birth.
#[test]
pub(super) fn invalidated_untouched_registration_names_its_actual_blocker() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance_semantic_loss(InstanceSemanticLoss {
            scope: InstanceScope::Exact(key.clone()),
            position: Some(SemanticPosition {
                domain: key.domain,
                ordinal: 1,
            }),
            reason: InstanceReason::SemanticLoss,
        });
    scene.registry.publish();
    assert_eq!(
        scene.registry.instance_state.records[&id].state,
        InstanceLifecycle::Uncertain,
        "the barrier loss invalidates the untouched instance"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "an invalidated instance never selects Joint late"
    );
    scene.registry.publish();
    let reasons: Vec<_> = scene
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        reasons,
        ["joint_birth_semantic_loss"],
        "the refused birth names the loss, not calls: {:?}",
        scene.registry.gaps()
    );
}

/// The first original of an untouched S1Only registration that
/// holds this pass's grant is not an S1Only journal subject (its
/// disposal would refuse the very key the late Joint feed seals),
/// exactly as for an unregistered key with a grant. Without the
/// grant, or once touched, it stays an S1Only subject.
#[test]
pub(super) fn late_grant_original_is_not_an_s1only_subject_until_touched() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, _id) = scene.register(1);
    let call = |ordinal| {
        AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            ordinal,
            s1_call("C_Sign", RV_OK, MECHANISM),
        )
    };
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(1)),
        "control: an S1Only registration without a grant is an S1Only subject"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    assert!(
        !scene.registry.admitted_feed_is_s1only(&call(1)),
        "an untouched registration holding a grant is not an S1Only subject"
    );
    scene.registry.publish();

    let mut touched = UnlinkedScene::new();
    touched.registry.note_journal_linked(true);
    let key = touched.key(1);
    touched.register(1);
    touched.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    touched.registry.publish();
    touched
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), touched.caller));
    assert!(
        touched
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41))
    );
    assert!(
        touched
            .registry
            .admitted_feed_is_s1only(&AdmittedInstanceCall::scripted(
                key.clone(),
                touched.caller,
                2,
                s1_call("C_Sign", RV_OK, MECHANISM),
            )),
        "a touched registration stays an S1Only subject despite a grant"
    );
}

/// A voided feed's original staged in the pass whose grant the
/// reseed will accept is not an S1-only subject: disposing it would
/// refuse the very key the reseed seals (live, every post-void
/// reseed died DomainTainted on its own traffic). Each reseed gate
/// alone keeps the original an S1-only subject: no grant, a grant
/// below the void fence, or an unhealthy session.
#[test]
pub(super) fn reseed_grant_original_is_not_an_s1only_subject() {
    // One domain: every grant re-scripts the same proof at a later
    // cut, so only the gate under test can refuse the reseed.
    let base = birth_receipt_with_cut(41);
    let at = |cut| {
        BootstrapReceipt::scripted(base.proof(), base.birth(), cut, base.closure_generation())
    };
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(scene.registry.install_joint_receipt(key.clone(), at(41)));
    scene.registry.publish();
    assert_eq!(scene.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
    scene.registry.pose_void_ended_feed_for_test(&key, 50);
    let caller = scene.caller;
    let call = |ordinal| {
        AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            ordinal,
            s1_call("C_Sign", RV_OK, MECHANISM),
        )
    };
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(60)),
        "control: a voided feed without a grant stages S1-only subjects"
    );

    let reoffer = |scene: &mut UnlinkedScene, cut| {
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), caller));
        assert!(scene.registry.install_joint_receipt(key.clone(), at(cut)));
    };
    reoffer(&mut scene, 45);
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(60)),
        "a below-fence grant will not reseed: the original stays a subject"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );

    scene.registry.pose_session_unhealthy_for_test();
    reoffer(&mut scene, 60);
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(61)),
        "an unhealthy session will not reseed: the original stays a subject"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );

    let mut healthy = UnlinkedScene::new();
    healthy.registry.note_journal_linked(true);
    let key = healthy.key(1);
    let (_, id) = healthy.register(1);
    healthy
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), healthy.caller));
    assert!(healthy.registry.install_joint_receipt(key.clone(), at(41)));
    healthy.registry.publish();
    healthy.registry.pose_void_ended_feed_for_test(&key, 50);
    healthy
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), healthy.caller));
    assert!(healthy.registry.install_joint_receipt(key.clone(), at(60)));
    assert!(
        !healthy
            .registry
            .admitted_feed_is_s1only(&AdmittedInstanceCall::scripted(
                key.clone(),
                healthy.caller,
                61,
                s1_call("C_Sign", RV_OK, MECHANISM),
            )),
        "the reseed pass's original belongs to the reseeded segment"
    );
    healthy.registry.publish();
    assert_eq!(
        healthy.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "the predicted reseed is the one the birth applies"
    );
}

/// Grant plus an exempted original that the drain then refuses:
/// the loss staged before the re-registration invalidates the
/// untouched instance, so the upgrade refuses with a named gap,
/// the exempted call still counts once via S1Only, the lane never
/// trips the watchdog, and a second call still progresses.
#[test]
pub(super) fn late_grant_exempted_original_refused_at_drain_counts_once() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance_semantic_loss(InstanceSemanticLoss {
            scope: InstanceScope::Exact(key.clone()),
            position: Some(SemanticPosition {
                domain: key.domain,
                ordinal: 1,
            }),
            reason: InstanceReason::SemanticLoss,
        });
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    let first = AdmittedInstanceCall::scripted(
        key.clone(),
        scene.caller,
        2,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        !scene.registry.admitted_feed_is_s1only(&first),
        "the first original is exempted while the grant is held"
    );
    scene.registry.observe_instance_semantic(first);
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "the invalidated feed never selects Joint late"
    );
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.subject
            == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_birth_semantic_loss"),
        "the refused birth names the loss: {:?}",
        scene.registry.gaps()
    );
    let observations = scene.registry.joint_observations(2);
    assert!(
        observations
            .unattributed
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 1),
        "the exempted call counts exactly once: {:?}",
        observations.unattributed
    );
    assert!(
        !observations
            .unattributed
            .iter()
            .any(|row| row.reason == "watchdog_no_progress"),
        "no watchdog trip: {:?}",
        observations.unattributed
    );
    let record = scene
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == id)
        .expect("edge retained");
    assert!(
        !record.feed.watchdog_tripped(),
        "the lane keeps progressing"
    );
    scene
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            3,
            s1_call("C_Sign", RV_OK, MECHANISM),
        ));
    scene.registry.publish();
    let later = scene.registry.joint_observations(3);
    assert!(
        later
            .unattributed
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 2),
        "a second call still progresses: {:?}",
        later.unattributed
    );
}

/// v080 joint-wedge (a) guard: a decline-capped row with a birth
/// mid-flight (staged unapplied grant) never evicts — evicting would
/// orphan the grant. The evict_safe structural check fails closed;
/// the refusal lands final exhausted instead of evicting. Twin: the
/// stranded predicate's own mid-flight case (behavior preserved by
/// the shared extraction).
#[test]
pub(super) fn jut_decline_capped_row_with_midflight_grant_never_evicts() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(3);
    let routers = vec![crate::discovery::instances::InstanceId::from_raw(3)];
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 103,
        exec_id: 1,
    };
    assert_eq!(key.image.task_cookie, 103);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &routers)
            .is_some(),
        "a lone applied row is structurally safe to evict"
    );
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt()),
        "the grant stages mid-flight"
    );
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &routers)
            .is_none(),
        "a mid-flight grant blocks eviction"
    );
    assert!(
        !scene
            .registry
            .joint_image_router_birth_stranded(image, &routers),
        "and the stranded predicate agrees"
    );
}

/// v080 joint-wedge (a) guard twin: eviction retires every matching
/// row but proves one replacement, so a multi-row observation never
/// evicts — it keeps its rows instead of displacing them.
#[test]
pub(super) fn jut_decline_capped_multi_row_observation_never_evicts() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(3);
    let module2 = ModuleKey::Physical {
        dev_major: 9,
        dev_minor: 9,
        ino: 9,
        sha256: None,
    };
    scene
        .registry
        .scripted_module_edge(module2.clone(), scene.caller);
    let key2 = InstanceKey::scripted(
        scene.domain,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 103,
            exec_id: 1,
        },
        crate::discovery::instances::InstanceId::from_raw(3),
        module2,
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key2, scene.caller));
    scene.registry.publish();
    let routers = vec![crate::discovery::instances::InstanceId::from_raw(3)];
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 103,
        exec_id: 1,
    };
    assert_eq!(key.image.task_cookie, 103);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &routers)
            .is_none(),
        "two matching rows block eviction"
    );
    assert!(
        !scene
            .registry
            .joint_image_router_birth_stranded(image, &routers),
        "and the stranded predicate agrees"
    );
}

/// v080 joint-wedge (a) guard twin: eviction needs lattice viability
/// for the fresh replacement — a spent id space refuses, so even a
/// lone row never evicts into identifier exhaustion.
#[test]
pub(super) fn jut_decline_capped_row_without_lattice_viability_never_evicts() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(3);
    scene.registry.instance_state.next_id = u32::MAX;
    let routers = vec![crate::discovery::instances::InstanceId::from_raw(3)];
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 103,
        exec_id: 1,
    };
    assert_eq!(key.image.task_cookie, 103);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &routers)
            .is_none(),
        "a refused lattice blocks eviction"
    );
    assert!(
        !scene
            .registry
            .joint_image_router_birth_stranded(image, &routers),
        "and the stranded predicate agrees"
    );
}
