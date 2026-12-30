//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// A loss before the first call leaves the registration uncertain. The next
/// birth proof selects Joint all the same: refused here, the call it comes
/// with would count without its key and bar every later birth.
#[test]
pub(super) fn a_loss_before_the_first_call_does_not_bar_the_next_birth() {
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
        Some(FeedMode::Joint),
        "{:?}",
        scene.registry.gaps()
    );
    // Each call counts exactly once and the lane keeps progressing.
    for calls in 1..3 {
        let call = s1_call("C_Sign", RV_OK, MECHANISM);
        scene
            .registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                scene.caller,
                41 + calls,
                call,
            ));
        scene.registry.publish();
        let mut edges = scene.registry.instance_semantic_edges();
        let record = edges.find(|record| record.id == id).expect("edge retained");
        assert_eq!(record.api_returns, Some(calls));
        assert!(!record.feed.watchdog_tripped());
    }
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
    let module2 = ModuleKey::Known {
        identity: crate::discovery::identity::KernelFileIdentity::scripted(9, 9, 9),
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
