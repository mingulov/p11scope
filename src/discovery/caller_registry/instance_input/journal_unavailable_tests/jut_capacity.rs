//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// Ordering twin for the staged-mapping priority: a staged-only
/// row blocked by a module-independent retained negative keeps
/// no priority. Domain/Task/Image match without the module id,
/// so the drain refuses the row and the mirror must sort it
/// with the churn; Module/Exact name a drained module id a
/// staged-only module cannot have yet (ids are never reused),
/// so they grant priority as before. Every kind asserts its
/// fits verdict and its drain fate.
#[test]
pub(super) fn staged_only_row_with_module_independent_negative_keeps_no_priority() {
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    // (kind, cookie, exec, router, blocked): the Module/Exact
    // negatives match on every field but the module id, so a
    // fits verdict pins the module exclusion precisely.
    for (kind, cookie, exec, router, blocked) in [
        (NegativeKind::Domain, 0, 0, 0, true),
        (NegativeKind::Task, 999, 0, 0, true),
        (NegativeKind::Image, 999, 1, 0, true),
        (NegativeKind::Module, 999, 1, 0, false),
        (NegativeKind::Exact, 999, 1, 99999, false),
    ] {
        let mut scene = UnlinkedScene::new();
        scene.registry.reference_instance_limit(1);
        let module = scene
            .registry
            .scripted_module_edge(scene.module.clone(), scene.caller);
        let junk = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 777,
                exec_id: 1,
            },
            InstanceId::from_raw(1000),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
        let genuine_caller = CallerId(8);
        let genuine_module = ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(9, 9, 99),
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
        assert!(
            scene
                .registry
                .retain_negative(
                    NegativeRecord {
                        domain: scene.domain,
                        cookie,
                        exec,
                        router,
                        module,
                        barrier: 0,
                        reasons: 0,
                        kind,
                        retirement: Some(InstanceReason::InstanceRetired),
                        authority_exhausted: false,
                    },
                    None,
                )
                .is_some(),
            "{kind:?}: the negative files"
        );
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
        if blocked {
            assert!(
                matches!(fit, Err(JointReceiptInstallRefusal::Capacity)),
                "{kind:?}: a negative-blocked staged-only row keeps no priority, got {fit:?}"
            );
        } else {
            assert!(
                fit.is_ok(),
                "{kind:?}: a staged-only row no negative can name must fit, got {fit:?}"
            );
        }
        drop(plan);
        scene.registry.publish();
        assert_eq!(
            scene.registry.instance_state.records.len(),
            usize::from(!blocked),
            "{kind:?}: drain fate"
        );
    }
}

/// A birth offered for a touched key whose registration already
/// drained refuses at the fits gate, for its earlier calls: its late birth
/// could never select Joint, so no grant is reserved for it.
/// (An untouched held key instead passes the gate: its first
/// call's birth selects Joint in place. A Joint-held duplicate
/// instead names AlreadySelected at the gate above and stays
/// final.) No journal link: linkage must not change the fits
/// verdict for a held key.
#[test]
pub(super) fn held_touched_key_birth_position_refuses_capacity() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let (key, _) = scene.register(0);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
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
            Err(JointReceiptInstallRefusal::CallsBeforeStart)
        ),
        "a touched held key is told as such, never selects late"
    );
}

/// A birth offered for a key already holding an installed Joint
/// feed is a healthy duplicate: the production reserve path
/// names it AlreadySelected exactly, never Capacity — a
/// transient verdict would defer, re-offer and evict a feed
/// that never failed. No capacity latch fires: nothing is
/// full. (Touched S1Only-held keys still refuse at
/// the fits gate, pinned beside this test.)
#[test]
pub(super) fn held_joint_key_birth_reserve_names_already_selected() {
    let mut scene = UnlinkedScene::new();
    let receipt = birth_receipt();
    let joint_key = scene.key(3);
    assert!(
        scene
            .registry
            .install_joint_receipt(joint_key.clone(), receipt),
        "the grant installs"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
    scene.registry.publish();
    assert_eq!(
        scene
            .registry
            .feed_mode_for_test(RegistryInstanceId::from_raw(0)),
        Some(FeedMode::Joint),
        "drained with a receipt on a linked journal"
    );
    assert_eq!(
        scene.registry.joint_feeds(),
        1,
        "the duplicate's feed is installed Joint"
    );
    // Stage the duplicate birth offer for the held key.
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
    let input = AdmittedInstanceCall::scripted(
        joint_key,
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        scene.registry.held_feed_is_not_s1only(&input),
        "a Joint-held key is a healthy duplicate"
    );
    assert!(
        matches!(
            scene.registry.reserve_admitted_joint_receipt(&input),
            Err(JointReceiptInstallRefusal::AlreadySelected)
        ),
        "a Joint-held duplicate names its selected feed, never capacity"
    );
    assert!(
        scene.registry.first_birth_capacity().is_none(),
        "a final duplicate latches no capacity arm"
    );
}

/// The birth-capacity latch ignores drained refusals: a touched
/// S1Only-held key refuses for its earlier calls (it needs
/// no slot), not for a full table, so it must not occupy the
/// first-arm slot. A later genuinely over-limit birth still
/// latches `fits` with its own table sizes.
#[test]
pub(super) fn birth_capacity_latch_ignores_drained_refusals() {
    let mut scene = UnlinkedScene::new();
    let (key, _) = scene.register(0);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    assert!(
        matches!(
            scene.registry.reserve_admitted_joint_receipt(&input),
            Err(JointReceiptInstallRefusal::CallsBeforeStart)
        ),
        "a touched held key is told as such, never selects late"
    );
    assert!(
        scene.registry.first_birth_capacity().is_none(),
        "a drained refusal latches no capacity arm"
    );
    // A genuinely over-limit birth still latches.
    scene.registry.reference_instance_limit(1);
    let fresh = scene.key(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(fresh.clone(), scene.caller));
    let fresh_input =
        AdmittedInstanceCall::scripted(fresh, scene.caller, 2, s1_call("C_Sign", RV_OK, MECHANISM));
    assert!(
        matches!(
            scene.registry.reserve_admitted_joint_receipt(&fresh_input),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "an over-limit birth refuses capacity"
    );
    let latched = scene
        .registry
        .first_birth_capacity()
        .expect("a genuine wall latches");
    assert_eq!(latched.arm, "fits");
    assert_eq!(
        (latched.records, latched.grants, latched.negatives),
        (1, 0, 0)
    );
}

/// `position()` authority guards: a wrong caller, a window past
/// the staged end, an unknown key and a first call from another
/// caller all refuse SubjectMismatch before any fits or
/// drain-state verdict. The matching control positions cleanly.
#[test]
pub(super) fn joint_position_rejects_foreign_plan_inputs() {
    let mut scene = UnlinkedScene::new();
    let key = scene.key(1);
    let strange = scene.key(9);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let good = AdmittedInstanceCall::scripted(
        key.clone(),
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    let foreign =
        AdmittedInstanceCall::scripted(key, CallerId(99), 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let unknown = AdmittedInstanceCall::scripted(
        strange,
        scene.caller,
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
    assert!(
        plan.position(&good, &window).is_ok(),
        "the staged registration positions"
    );
    assert!(
        matches!(
            plan.position(&foreign, &window),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "a wrong caller never positions"
    );
    let stale = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len + 1,
    };
    assert!(
        matches!(
            plan.position(&good, &stale),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "a window past the staged end is stale"
    );
    assert!(
        matches!(
            plan.position(&unknown, &window),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "an unstaged key never positions"
    );
    drop(plan);
    // A first call from another caller mismatches the staged row.
    let mut scene = UnlinkedScene::new();
    let key = scene.key(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    scene
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            CallerId(99),
            5,
            s1_call("C_Sign", RV_OK, MECHANISM),
        ));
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
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "a first call from another caller never positions"
    );
}

/// Ordering control for the staged-mapping priority: a
/// mapping staged AFTER the genuine registration applies
/// after it at the drain, so the row still cannot mint and
/// keeps no priority.
#[test]
pub(super) fn mapping_staged_after_registration_grants_no_priority() {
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
    let genuine_module = ModuleKey::Known {
        identity: crate::discovery::identity::KernelFileIdentity::scripted(9, 9, 99),
        sha256: None,
    };
    let genuine = InstanceKey::scripted(
        scene.domain,
        ImageIdentity {
            task_cookie: 999,
            exec_id: 1,
        },
        InstanceId::from_raw(99999),
        genuine_module.clone(),
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
    scene.registry.note_mapping(
        genuine_caller,
        4242,
        ModuleInfo {
            path: "/genuine/driver.so".into(),
            key: genuine_module,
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
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a late mapping cannot mint the earlier registration at the drain"
    );
}
