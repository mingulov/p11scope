//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
