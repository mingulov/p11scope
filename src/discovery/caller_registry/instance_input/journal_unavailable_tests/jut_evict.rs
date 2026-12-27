//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// The evict-unsafe mirror agrees with eviction safety on every
/// gate: a mid-flight grant names itself, and only it.
#[test]
pub(super) fn evict_unsafe_names_mid_flight_grant() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(0);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_some(),
        "precondition: the single row evicts"
    );
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt()),
        "a mid-flight grant plants"
    );
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_none(),
        "the grant blocks eviction"
    );
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(key.image, &[key.router]),
        Some("mid_flight_grant"),
        "the mirror names the blocking gate"
    );
}

/// Two rows under one observed image refuse eviction (the atomic
/// eviction would retire both but viability proves one
/// replacement), and the mirror names the multi-row gate.
#[test]
pub(super) fn evict_unsafe_names_multi_row() {
    let mut scene = UnlinkedScene::new();
    let image = ImageIdentity {
        task_cookie: 100,
        exec_id: 1,
    };
    for router in [0u64, 1] {
        let key = InstanceKey::scripted(
            scene.domain,
            image,
            InstanceId::from_raw(router),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key, scene.caller));
        scene.registry.publish();
    }
    let routers = [InstanceId::from_raw(0), InstanceId::from_raw(1)];
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &routers)
            .is_none(),
        "two rows refuse eviction"
    );
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(image, &routers),
        Some("multi_row"),
        "the mirror names the blocking gate"
    );
}

/// A fresh registration the lattice would refuse blocks eviction
/// (evicting would destroy live S1 for no recovery), and the
/// mirror names the viability gate.
#[test]
pub(super) fn evict_unsafe_names_fresh_viability_refused() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(0);
    scene.registry.instance_state.next_id = u32::MAX;
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_none(),
        "a refused replacement blocks eviction"
    );
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(key.image, &[key.router]),
        Some("fresh_viability_refused"),
        "the mirror names the blocking gate"
    );
}

/// Zero matching rows (a retired-row or empty-router re-offer
/// past cap) refuse eviction, and the mirror names the
/// no-matching-row gate — both arms: no row at all, and a row
/// whose record lookup misses.
#[test]
pub(super) fn evict_unsafe_names_no_matching_row() {
    let mut scene = UnlinkedScene::new();
    // Arm one: nothing registered under the queried image.
    let bare = scene.key(0);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(bare.image, &[bare.router])
            .is_none(),
        "zero rows refuse eviction"
    );
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(bare.image, &[bare.router]),
        Some("no_matching_row"),
        "the mirror names the blocking gate"
    );
    // Arm two: a registered row whose record lookup misses (the
    // narrow pose pulls only the record; the mirror reads the
    // record map, nothing else runs after).
    let (key, id) = scene.register(0);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_some(),
        "precondition: the single row evicts"
    );
    scene.registry.instance_state.records.remove(&id);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_none(),
        "a record miss refuses eviction"
    );
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(key.image, &[key.router]),
        Some("no_matching_row"),
        "the mirror names the blocking gate"
    );
}

/// A remapped key (the applied-key index disagreeing with the
/// key map) reads as no matching row: the round-trip admits only
/// rows the key map still holds under the bucket's id.
#[test]
pub(super) fn evict_unsafe_ignores_stale_bucket_id() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(0);
    let (_, other) = scene.register(1);
    scene
        .registry
        .instance_state
        .by_key
        .insert(key.clone(), other);
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(key.image, &[key.router]),
        Some("no_matching_row"),
        "a stale bucket id reads as no matching row"
    );
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_none(),
        "the decision refuses the row its reason refuses"
    );
}

/// A safe eviction reads safe on both sides, and no-evict rows
/// fire once per distinct reason.
#[test]
pub(super) fn evict_safe_mirror_agrees_and_rows_once() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(0);
    assert!(
        scene
            .registry
            .joint_image_router_evict_safe(key.image, &[key.router])
            .is_some(),
        "the single viable row evicts"
    );
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_unsafe_reason(key.image, &[key.router]),
        None,
        "the mirror agrees"
    );
    assert!(
        scene.registry.note_evict_unsafe_once("mid_flight_grant"),
        "the first row fires"
    );
    assert!(
        !scene.registry.note_evict_unsafe_once("mid_flight_grant"),
        "a repeat rows nothing"
    );
    assert!(
        scene.registry.note_evict_unsafe_once("multi_row"),
        "a new reason rows"
    );
}

/// Folding the earliest instance raises the pair's observed
/// floor: a physical use between the old and new floor is
/// disclosed on the next publication. Folding the last instance
/// drops the pair, so no stale floor is ever re-examined.
#[test]
pub(super) fn fold_updates_observe_floor_for_coverage() {
    let mut scene = UnlinkedScene::new();
    scene
        .registry
        .note_counted_use(None, scene.caller, &scene.module, 3, 300, 300, 0);
    scene.registry.publish();
    let (_, early) = scene.register_at(0, 100);
    let (_, late) = scene.register_at(1, 500);
    assert!(
        scene.registry.gaps().is_empty(),
        "the floor precedes the use, so no gap"
    );
    scene.registry.take_instance_for_fold(early);
    scene.registry.publish();
    let module = scene.registry.module_id_for(&scene.module).unwrap();
    assert_eq!(
        scene.registry.observe_floor_for_test(scene.caller, module),
        Some(500),
        "the fold raises the observed floor"
    );
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.subject
            == "physical provider use preceded first observed semantic registration"),
        "the risen floor discloses the earlier use: {:?}",
        scene.registry.gaps()
    );
    scene.registry.take_instance_for_fold(late);
    scene.registry.publish();
    assert_eq!(
        scene.registry.observe_floor_for_test(scene.caller, module),
        None,
        "folding the last instance drops the pair"
    );
}
