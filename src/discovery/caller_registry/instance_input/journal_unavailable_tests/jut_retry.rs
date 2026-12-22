//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// A filtered late grant for an already-registered key must name a
/// gap: the exempted original was neither disposed as S1Only nor
/// consumed by a Joint feed, so silence would drop the birth.
/// The call still counts once and the lane never trips.
#[test]
pub(super) fn filtered_late_grant_for_registered_key_names_gap_and_counts_once() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    {
        let grant = scene
            .registry
            .grants
            .joint_grants
            .get_mut(&key)
            .expect("grant installed");
        grant.origin = Some(CollectedCallOrigin::scripted(999));
        grant.registration = Some(0);
        scene.registry.grants.origin_grant_keys.insert(key.clone());
    }
    let first = AdmittedInstanceCall::scripted(
        key.clone(),
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        !scene.registry.admitted_feed_is_s1only(&first),
        "the first original is exempted while the grant is held"
    );
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "a filtered grant never selects Joint"
    );
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.subject
            == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_birth_original_mismatch"),
        "the filtered birth is named: {:?}",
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
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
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

/// The upgrade needs a linked journal: on an unlinked lane the
/// retry grant routes through the backstop, discloses once, and
/// the feed stays S1Only.
#[test]
pub(super) fn retry_upgrade_refused_on_unlinked_attachment() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the retry grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "no upgrade without a linked journal"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    assert_eq!(scene.registry.joint_backstop_routed(), 1);
}

/// A retry grant against an already-Joint feed changes nothing:
/// no second feed is counted and the mode never flaps.
#[test]
pub(super) fn retry_grant_against_joint_feed_changes_nothing() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(7)),
        "the first grant installs"
    );
    let (_, id) = scene.register(1);
    assert_eq!(scene.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
    assert_eq!(scene.registry.joint_feeds(), 1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the retry grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "a Joint feed never reflaps"
    );
    assert_eq!(scene.registry.joint_feeds(), 1, "no second feed counted");
    assert_eq!(
        scene.registry.feed_frontier_for_test(id),
        Some(0),
        "the first birth keeps its frontier"
    );
}

/// A watchdog-tripped feed never upgrades: the lane is held for
/// exit and no seal will settle again.
#[test]
pub(super) fn retry_upgrade_refused_after_watchdog_trip() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene.registry.note_joint_watchdog_trip();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the retry grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "a tripped feed never upgrades"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
}

/// The fits gate admits a birth retry for a pristine registered
/// key: the row consumes no new slot (its record already holds
/// one), so the retry path reaches the installer instead of
/// refusing Capacity.
#[test]
pub(super) fn birth_retry_for_pristine_registered_key_passes_fits() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        plan.position(&input, &window).is_ok(),
        "a pristine registered row fits its retry"
    );
}

/// ...and a registered key that already returned a call refuses
/// at the fits gate: its late birth could never select Joint.
#[test]
pub(super) fn birth_retry_for_touched_registered_key_stays_capacity() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    scene.register(1);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 2, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a touched row still refuses Capacity"
    );
}

/// ...while a watchdog-tripped registered key still refuses at
/// the fits gate: no grant is reserved for a feed that can
/// never consume it.
#[test]
pub(super) fn birth_retry_for_tripped_registered_key_stays_capacity() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    scene.register(1);
    scene.registry.note_joint_watchdog_trip();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a tripped row still refuses Capacity"
    );
}

/// First-quantum wall: the genuine caller's module and edge
/// exist only as a staged `NoteMapping` ahead of its staged
/// registration (the census stages both; the drain applies
/// the mapping first). The fits priority must see that staged
/// mapping, or the genuine row sorts with the unbound churn
/// by registration order and a full staging window refuses
/// its birth on an otherwise idle registry.
#[test]
pub(super) fn genuine_birth_with_only_staged_mapping_still_fits() {
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    let mut scene = UnlinkedScene::new();
    scene.registry.reference_instance_limit(8);
    for i in 0..8u64 {
        let junk = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 777,
                exec_id: 1,
            },
            InstanceId::from_raw(1000 + i),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
    }
    let genuine_caller = CallerId(8);
    let genuine_module = ModuleKey::Physical {
        dev_major: 9,
        dev_minor: 9,
        ino: 99,
        sha256: None,
    };
    scene.registry.note_mapping(
        genuine_caller,
        4242,
        ModuleInfo {
            path: "/genuine/driver.so".into(),
            key: genuine_module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: None,
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: None,
            admission_reasons: Vec::new(),
        },
        1,
    );
    let genuine = InstanceKey::scripted(
        scene.domain,
        ImageIdentity {
            task_cookie: 999,
            exec_id: 1,
        },
        InstanceId::from_raw(99999),
        genuine_module,
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
    let input = AdmittedInstanceCall::scripted(
        genuine,
        genuine_caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    let fit = plan.position(&input, &window);
    assert!(
        fit.is_ok(),
        "genuine birth behind churn with a staged mapping must fit, got {fit:?}"
    );
    drop(plan);
    scene.registry.publish();
    assert_eq!(
        scene.registry.instance_state.records.len(),
        1,
        "the drain mints only the genuine row"
    );
}

/// Validation drops origin grants that no staged row proves this
/// epoch: an unstaged posed origin is gone after publish, and the
/// origin set tracks the drop.
#[test]
pub(super) fn unstaged_origin_grant_drops_at_validation() {
    let mut scene = UnlinkedScene::new();
    let key = scene.key(1);
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the grant installs"
    );
    {
        let grant = scene
            .registry
            .grants
            .joint_grants
            .get_mut(&key)
            .expect("grant installed");
        grant.origin = Some(CollectedCallOrigin::scripted(999));
        grant.registration = Some(0);
        scene.registry.grants.origin_grant_keys.insert(key.clone());
    }
    assert!(
        scene.registry.grants.joint_grants.contains_key(&key),
        "precondition: the posed origin is installed"
    );
    scene.registry.publish();
    assert!(
        !scene.registry.grants.joint_grants.contains_key(&key),
        "validation drops the unstaged origin"
    );
    assert!(
        scene.registry.origin_grant_set_matches_for_test(),
        "the origin set tracks the drop"
    );
}
