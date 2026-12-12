//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

/// The birth-capacity latch names the first `Capacity` arm and
/// freezes its table sizes: a later refusal at new sizes must
/// not overwrite it. Diagnostics only; the errors are unchanged.
#[test]
pub(super) fn birth_capacity_latch_freezes_first_arm() {
    let mut scene = UnlinkedScene::new();
    assert!(scene.registry.first_birth_capacity().is_none());
    scene.registry.reference_instance_limit(1);
    scene.register(0);
    // Stage a second key without draining: the one record fills
    // the limit, so the new row cannot fit.
    let key1 = scene.key(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key1.clone(), scene.caller));
    let input1 = AdmittedInstanceCall::scripted(key1, scene.caller, 1, s1_call("C_Sign", 0, 0));
    assert!(matches!(
        scene.registry.reserve_admitted_joint_receipt(&input1),
        Err(JointReceiptInstallRefusal::Capacity)
    ));
    let latched = scene
        .registry
        .first_birth_capacity()
        .expect("fits refusal latches");
    assert_eq!(latched.arm, "fits");
    assert_eq!(
        (latched.records, latched.grants, latched.negatives),
        (1, 0, 0)
    );
    // A second refusal at new sizes keeps the first snapshot.
    scene.registry.reference_instance_limit(2);
    scene.register(1);
    let key2 = scene.key(2);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key2.clone(), scene.caller));
    let input2 = AdmittedInstanceCall::scripted(key2, scene.caller, 2, s1_call("C_Sign", 0, 0));
    assert!(matches!(
        scene.registry.reserve_admitted_joint_receipt(&input2),
        Err(JointReceiptInstallRefusal::Capacity)
    ));
    let kept = scene.registry.first_birth_capacity().expect("latch sticks");
    assert_eq!(kept.arm, "fits");
    assert_eq!((kept.records, kept.grants, kept.negatives), (1, 0, 0));
}

/// P6 wall: eight staged junk rows ahead of one genuine row
/// must not wall the genuine birth's fits assignment.
/// Scaled-down wall (limit 8, genuine ninth): same code path
/// as the live 4095-row wall. The drain fate per flavor is
/// pinned to document the accounting: bound churn mints
/// (real cap); drain-refused flavors (unbound caller,
/// unidentified module, zero cookie, caller-mismatched
/// re-registration, negative-blocked scope) must neither
/// mint nor consume a genuine row's slot.
#[test]
pub(super) fn p6_genuine_birth_behind_churn_still_registers() {
    #[derive(Clone, Copy)]
    enum Flavor {
        BoundChurn,
        UnboundCaller,
        UnidentifiedModule,
        CookieZero,
        CallerMismatch,
        NegativeBlocked,
    }
    impl Flavor {
        fn name(self) -> &'static str {
            match self {
                Self::BoundChurn => "bound_churn",
                Self::UnboundCaller => "unbound_caller",
                Self::UnidentifiedModule => "unidentified_module",
                Self::CookieZero => "cookie_zero",
                Self::CallerMismatch => "caller_mismatch",
                Self::NegativeBlocked => "negative_blocked",
            }
        }
        fn junk(self, scene: &UnlinkedScene, i: u64) -> (InstanceKey, CallerId) {
            let image = |task_cookie| ImageIdentity {
                task_cookie,
                exec_id: 1,
            };
            match self {
                Self::BoundChurn => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(i),
                        scene.module.clone(),
                    ),
                    scene.caller,
                ),
                Self::UnboundCaller => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(1000 + i),
                        scene.module.clone(),
                    ),
                    CallerId(99),
                ),
                Self::UnidentifiedModule => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(2000 + i),
                        ModuleKey::Unidentified {
                            path: format!("/junk/{i}"),
                        },
                    ),
                    scene.caller,
                ),
                Self::CookieZero => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(0),
                        InstanceId::from_raw(3000 + i),
                        scene.module.clone(),
                    ),
                    scene.caller,
                ),
                // Same keys the setup pre-minted, re-staged
                // under a stranger: bound and edged, but the
                // drain refuses the caller mismatch.
                Self::CallerMismatch => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(4000 + i),
                        scene.module.clone(),
                    ),
                    CallerId(99),
                ),
                // Bound and edged like churn, but the setup's
                // negative blocks the whole cookie scope.
                Self::NegativeBlocked => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(5000 + i),
                        scene.module.clone(),
                    ),
                    scene.caller,
                ),
            }
        }
        /// Flavor setup before staging: limit, edges, records,
        /// negatives. Returns the expected record count after
        /// the final drain.
        fn setup(self, scene: &mut UnlinkedScene) -> usize {
            match self {
                Self::CallerMismatch => {
                    scene.registry.reference_instance_limit(16);
                    scene
                        .registry
                        .scripted_module_edge(scene.module.clone(), CallerId(99));
                    // Pre-mint the junk keys under the genuine
                    // caller, so the staged rows hit by_key
                    // with a mismatched caller.
                    for i in 0..8u64 {
                        let (key, _) = self.junk(scene, i);
                        scene
                            .registry
                            .note_instance(AdmittedInstance::scripted(key, scene.caller));
                    }
                    scene.registry.publish();
                    9
                }
                Self::NegativeBlocked => {
                    scene.registry.reference_instance_limit(8);
                    let module = scene
                        .registry
                        .scripted_module_edge(scene.module.clone(), scene.caller);
                    assert!(
                        scene
                            .registry
                            .retain_negative(
                                NegativeRecord {
                                    domain: scene.domain,
                                    cookie: 777,
                                    exec: 0,
                                    router: 0,
                                    module,
                                    barrier: 0,
                                    reasons: 0,
                                    kind: NegativeKind::Task,
                                    retirement: Some(InstanceReason::InstanceRetired),
                                    authority_exhausted: false,
                                },
                                None,
                            )
                            .is_some(),
                        "the Task negative files"
                    );
                    1
                }
                Self::BoundChurn => {
                    scene.registry.reference_instance_limit(8);
                    8
                }
                _ => {
                    scene.registry.reference_instance_limit(8);
                    1
                }
            }
        }
    }
    for flavor in [
        Flavor::BoundChurn,
        Flavor::UnboundCaller,
        Flavor::UnidentifiedModule,
        Flavor::CookieZero,
        Flavor::CallerMismatch,
        Flavor::NegativeBlocked,
    ] {
        let name = flavor.name();
        let mut scene = UnlinkedScene::new();
        let expected_records = flavor.setup(&mut scene);
        for i in 0..8u64 {
            let (key, caller) = flavor.junk(&scene, i);
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(key, caller));
        }
        let genuine = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 999,
                exec_id: 1,
            },
            InstanceId::from_raw(99999),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(genuine.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            genuine,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        // The wall bites in position() (fits assignment), which
        // needs no origin; the full reserve path also demands a
        // collected origin that scripted inputs cannot carry.
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        let fit = plan.position(&input, &window);
        if name == "bound_churn" {
            // Control: eight bound rows are a real cap; the
            // genuine ninth stays refused (over-commit
            // prevention preserved).
            assert!(
                matches!(fit, Err(JointReceiptInstallRefusal::Capacity)),
                "{name}: real cap still refuses"
            );
        } else {
            match fit {
                Ok(_) => {}
                Err(refusal) => {
                    panic!("{name}: genuine birth behind churn must fit, got {refusal:?}")
                }
            }
        }
        drop(plan);
        scene.registry.publish();
        let records = scene.registry.instance_state.records.len();
        // Bound churn mints (real cap); every drain-refused
        // flavor leaves only mintable rows as records.
        assert_eq!(records, expected_records, "{name}: drain fate");
    }
}
