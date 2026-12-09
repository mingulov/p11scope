//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// r9 wedge (shape B): a resumable fallback feed whose staged head
/// seals never consume holds every birth arm closed (upgrade sees
/// after-calls, reseed needs drained staging, doomed-awaiting
/// needs a non-resumable segment), so fresh births refuse
/// Capacity forever while deferred inputs go stale. Past the
/// head-stuck TTL the tick expires the stale head with a named
/// gap instead of holding it forever: the window closes counted,
/// and the drained feed can reseed on the next fresh birth.
#[test]
pub(super) fn stuck_backlog_head_expires_with_named_gap() {
    let mut scene = UnlinkedScene::new();
    let (key, id) = scene.register(0);
    scene
        .registry
        .pose_fallback_feed_for_test(&key, true, birth_receipt());
    scene.registry.pose_staged_head_for_test(&key, 41);
    assert_eq!(
        scene.registry.feed_staged_len_for_test(id),
        Some(1),
        "posed backlog head stages"
    );
    // The first tick arms the streak at zero; TTL further ticks
    // hold the head inside its grace.
    for _ in 0..=crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES {
        scene.registry.tick_reseed_cooldowns();
    }
    assert_eq!(
        scene.registry.feed_staged_len_for_test(id),
        Some(1),
        "the TTL grace holds a fresh head"
    );
    assert!(
        !scene
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("backlog_head_expired")),
        "no expiry row inside the grace: {:?}",
        scene.registry.gaps()
    );
    scene.registry.tick_reseed_cooldowns();
    assert_eq!(
        scene.registry.feed_staged_len_for_test(id),
        Some(0),
        "the stale head expires past the TTL"
    );
    // Gap rows stage as mutations; publish applies them.
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.reason
            == format!(
                "joint_backlog_head_expired ttl={} age={} pos=41",
                crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES,
                crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES + 1,
            )),
        "the expiry rows exactly once with its age: {:?}",
        scene.registry.gaps()
    );
    assert_eq!(
        scene.registry.feed_frontier_for_test(id),
        Some(41),
        "the frontier advances past the disposed head"
    );
    assert!(
        scene.registry.joint_reseed_eligible(&key),
        "the drained feed can reseed on the next fresh birth"
    );
}

/// Twin: a doomed-awaiting feed (non-resumable fallback) keeps its
/// backlog untouched past the TTL — the doomed arm already owns
/// that disposal (it disposes counted at reseed), so the stuck
/// backstop must not fire while any birth arm stands open.
#[test]
pub(super) fn doomed_awaiting_backlog_never_expires() {
    let mut scene = UnlinkedScene::new();
    let (key, id) = scene.register(0);
    assert!(
        !scene.registry.joint_doomed_awaiting(&key),
        "precondition: pristine feed is not doomed-awaiting"
    );
    scene
        .registry
        .pose_fallback_feed_for_test(&key, false, birth_receipt());
    scene.registry.pose_staged_head_for_test(&key, 41);
    assert!(
        scene.registry.joint_doomed_awaiting(&key),
        "precondition: the pose opens the doomed arm"
    );
    for _ in 0..=crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES + 1 {
        scene.registry.tick_reseed_cooldowns();
    }
    assert_eq!(
        scene.registry.feed_staged_len_for_test(id),
        Some(1),
        "an open arm keeps the backlog intact"
    );
    scene.registry.publish();
    assert!(
        !scene
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("backlog_head_expired")),
        "no expiry row while an arm stands open: {:?}",
        scene.registry.gaps()
    );
}

/// Held-row Capacity names its drain state: a held key whose
/// feed closes every arm stashes its upgrade-block reason at
/// the fits refusal (diagnostics only, never authority), the
/// coordinator takes each distinct value once, and the genuine
/// first-arm latch stays untouched.
#[test]
pub(super) fn held_capacity_row_stashes_its_blocker_once() {
    let mut scene = UnlinkedScene::new();
    let (key, _id) = scene.register(0);
    scene
        .registry
        .pose_fallback_feed_for_test(&key, true, birth_receipt());
    scene.registry.pose_staged_head_for_test(&key, 41);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input = AdmittedInstanceCall::scripted(key, scene.caller, 9, s1_call("C_Sign", 0, 0));
    assert!(matches!(
        scene.registry.reserve_admitted_joint_receipt(&input),
        Err(JointReceiptInstallRefusal::Capacity)
    ));
    let blocker = scene
        .registry
        .take_held_capacity_blocker_if_new()
        .expect("the held refusal stashes its blocker");
    assert!(
        blocker.contains("feed_selected"),
        "the S1Only receipt names the hold: {blocker}"
    );
    assert!(
        scene.registry.take_held_capacity_blocker_if_new().is_none(),
        "each distinct blocker takes once"
    );
    assert!(
        scene.registry.first_birth_capacity().is_none(),
        "held rows never occupy the genuine first-arm latch"
    );
}
