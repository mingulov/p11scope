//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

//! Twins for the image-router indexes (D3): the re-offer eviction
//! probes (`registered`, `evict_safe`) match image plus router
//! without domain or module. Every assertion below compares the
//! indexed probe against the old full-scan oracle inline, across
//! triple-sharing keys, grant blocks, grant consume, and folds.

use super::*;

/// The old `by_key` scan behind `joint_image_router_registered`.
fn registered_scan(scene: &UnlinkedScene, image: ImageIdentity, routers: &[InstanceId]) -> bool {
    scene.registry.instance_state.by_key.keys().any(|key| {
        key.image.task_cookie == image.task_cookie
            && key.image.exec_id == image.exec_id
            && routers.contains(&key.router)
    })
}

/// The old scans behind `joint_image_router_evict_safe` (grant
/// scan, key scan, then the shared lattice), verbatim.
fn evict_safe_scan(
    scene: &UnlinkedScene,
    image: ImageIdentity,
    routers: &[InstanceId],
) -> Option<InstanceKey> {
    if scene
        .registry
        .joint_grant_keys_for_test()
        .iter()
        .any(|key| {
            key.image.task_cookie == image.task_cookie
                && key.image.exec_id == image.exec_id
                && routers.contains(&key.router)
        })
    {
        return None;
    }
    let mut matching = None;
    for key in scene.registry.instance_state.by_key.keys() {
        if key.image.task_cookie != image.task_cookie
            || key.image.exec_id != image.exec_id
            || !routers.contains(&key.router)
        {
            continue;
        }
        if matching.is_some() {
            return None;
        }
        matching = Some(key.clone());
    }
    let key = matching?;
    let record = scene
        .registry
        .instance_state
        .by_key
        .get(&key)
        .and_then(|id| {
            scene.registry.instance_state.semantics.get(id)?;
            scene.registry.instance_state.records.get(id)
        })?;
    if !matches!(
        scene.registry.registration_decision(
            RegistrationKey::Fresh {
                domain: key.domain,
                image: key.image,
            },
            &key.module,
            record.caller,
            None,
            None,
        ),
        RegistrationOutcome::Accept { .. }
    ) {
        return None;
    }
    Some(key)
}

fn assert_registered_matches_oracle(
    scene: &UnlinkedScene,
    what: &str,
    image: ImageIdentity,
    routers: &[InstanceId],
) {
    assert_eq!(
        scene.registry.joint_image_router_registered(image, routers),
        registered_scan(scene, image, routers),
        "{what}: indexed registered matches the scan"
    );
}

fn assert_evict_matches_oracle(
    scene: &UnlinkedScene,
    what: &str,
    image: ImageIdentity,
    routers: &[InstanceId],
) {
    assert_eq!(
        scene.registry.joint_image_router_evict_safe(image, routers),
        evict_safe_scan(scene, image, routers),
        "{what}: indexed evict_safe matches the scan"
    );
}

#[test]
pub(super) fn image_router_probes_match_scan_oracles() {
    let mut scene = UnlinkedScene::with_limits(64);
    let module_b = ModuleKey::Known {
        identity: crate::discovery::identity::KernelFileIdentity::scripted(9, 9, 99),
        sha256: None,
    };
    scene
        .registry
        .scripted_module_edge(module_b.clone(), scene.caller);
    let image = ImageIdentity {
        task_cookie: 500,
        exec_id: 3,
    };
    let router_a = InstanceId::from_raw(11);
    let router_b = InstanceId::from_raw(12);
    // A and B share the image under the scene module; C shares A's
    // full triple under a different module (distinct key, same
    // probe bucket — domain and module never discriminate).
    let (key_a, id_a) = scene.register_key(InstanceKey::scripted(
        scene.domain,
        image,
        router_a,
        scene.module.clone(),
    ));
    let (key_b, id_b) = scene.register_key(InstanceKey::scripted(
        scene.domain,
        image,
        router_b,
        scene.module.clone(),
    ));
    let (_key_c, id_c) = scene.register_key(InstanceKey::scripted(
        scene.domain,
        image,
        router_a,
        module_b,
    ));
    assert_eq!(
        scene.registry.key_triple_len_for_test(500, 3, router_a),
        2,
        "A and C share one triple bucket"
    );
    assert_eq!(
        scene.registry.key_triple_len_for_test(500, 3, router_b),
        1,
        "B holds its triple alone"
    );
    assert_registered_matches_oracle(&scene, "shared triple", image, &[router_a]);
    assert_registered_matches_oracle(&scene, "lone triple", image, &[router_b]);
    assert_registered_matches_oracle(
        &scene,
        "unrouted router",
        image,
        &[InstanceId::from_raw(99)],
    );
    assert_registered_matches_oracle(
        &scene,
        "foreign image",
        ImageIdentity {
            task_cookie: 501,
            exec_id: 3,
        },
        &[router_a, router_b],
    );
    assert!(
        scene
            .registry
            .joint_image_router_registered(image, &[router_a]),
        "the shared triple reads registered"
    );
    // Two rows under one triple: the count arm refuses without
    // reaching the lattice.
    assert_evict_matches_oracle(&scene, "two rows", image, &[router_a]);
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &[router_a]),
        None,
        "two rows sharing a triple never evict"
    );
    assert_evict_matches_oracle(&scene, "one row", image, &[router_b]);

    // Fold A and C away: B stands alone, and the buckets drop.
    scene.registry.take_instance_for_fold(id_a);
    scene.registry.take_instance_for_fold(id_c);
    assert_eq!(
        scene.registry.key_triple_len_for_test(500, 3, router_a),
        0,
        "the emptied bucket drops"
    );
    assert_registered_matches_oracle(&scene, "folded triple", image, &[router_a]);
    assert!(
        !scene
            .registry
            .joint_image_router_registered(image, &[router_a]),
        "the folded triple reads unregistered"
    );
    assert_evict_matches_oracle(&scene, "lone survivor", image, &[router_b]);
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &[router_b]),
        Some(key_b.clone()),
        "one lattice-clean row evicts"
    );

    // A staged grant blocks the lone row (mid-flight birth); the
    // registration drain consumes it and eviction reopens.
    assert!(
        scene
            .registry
            .install_joint_receipt(key_b.clone(), birth_receipt()),
        "the grant installs"
    );
    assert_eq!(
        scene.registry.grant_triple_count_for_test(500, 3, router_b),
        1,
        "the grant counts its triple"
    );
    assert_evict_matches_oracle(&scene, "grant blocked", image, &[router_b]);
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &[router_b]),
        None,
        "the mid-flight grant blocks eviction"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key_b.clone(), scene.caller));
    scene.registry.publish();
    assert_eq!(
        scene.registry.grant_triple_count_for_test(500, 3, router_b),
        0,
        "the drain consumes the grant triple"
    );
    assert_evict_matches_oracle(&scene, "grant consumed", image, &[router_b]);
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &[router_b]),
        Some(key_b.clone()),
        "eviction reopens once the grant applies"
    );

    // Fold B: nothing registered, nothing evicts.
    scene.registry.take_instance_for_fold(id_b);
    assert_registered_matches_oracle(&scene, "all folded", image, &[router_b]);
    assert_evict_matches_oracle(&scene, "no rows", image, &[router_b]);
    assert_eq!(
        scene
            .registry
            .joint_image_router_evict_safe(image, &[router_b]),
        None,
        "no rows: nothing evicts"
    );
    let _ = key_a;
}
