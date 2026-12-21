
/// Every forced refusal arm terminalizes identically over 64 or
/// 4096 background grants: error exits scan no more than the
/// deciding pass.
#[test]
fn meter_decide_refusal_visits_stay_bounded() {
    use crate::discovery::engine::inventory_coordinator::semantics::ForcePrepareRefusal;
    use crate::inventory_semantics::RetainedJointBirths;
    for arm in [
        ForcePrepareRefusal::Duplicate,
        ForcePrepareRefusal::CapacityCount,
        ForcePrepareRefusal::CapacityBytes,
    ] {
        let mut seen: Vec<(usize, usize)> = Vec::new();
        for n in [64u64, 4096] {
            let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
            install_background_grants(&mut scene, n);
            let expected = {
                let coordinator = &mut scene.real.scene.coordinator;
                coordinator.force_prepare_refusal_for_test(arm);
                coordinator
                    .prepared_semantic_batch()
                    .expect("a batch is staged")
                    .current_receipts()
                    .iter()
                    .filter(|receipt| receipt.birth_quantum().is_some())
                    .count()
            };
            let mut births = RetainedJointBirths::new();
            meter_reset(&scene);
            let disposition = scene
                .real
                .scene
                .coordinator
                .decide_joint_births(
                    &ingested,
                    &scene.producers,
                    &mut births,
                    |_, _, _, _, _, _| panic!("a refused pass decides before any consume"),
                )
                .expect("the wrapper terminalizes the refusal");
            let pass = disposition.pass.expect("a terminal pass accounts");
            assert_eq!(pass.installed, 0, "nothing installs on refusal");
            assert_eq!(
                pass.refused, expected,
                "the terminal pass counts birth-bearing receipts"
            );
            let (registry, instance) = meter_visits(&scene);
            assert!(
                registry <= 128,
                "{arm:?} registry visits {registry} stay batch-shaped over {n} grants"
            );
            assert!(
                instance <= 128,
                "{arm:?} instance visits {instance} stay batch-shaped over {n} grants"
            );
            seen.push((registry, instance));
        }
        assert!(
            seen[1].0 <= seen[0].0 + 64,
            "{arm:?} registry visits do not grow with grants: {seen:?}"
        );
        assert!(
            seen[1].1 <= seen[0].1 + 64,
            "{arm:?} instance visits do not grow with grants: {seen:?}"
        );
    }
}

/// A foreign batch refuses before preparation at any grant-map
/// size: the owner check probes, never scans.
#[test]
fn meter_decide_foreign_visits_stay_bounded() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::RetainedJointBirths;
    let mut seen: Vec<(usize, usize)> = Vec::new();
    for n in [64u64, 4096] {
        let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
        install_background_grants(&mut scene, n);
        let foreign = crate::attach::SessionDrainProducers::test_pair(
            NativeDomainId::mint(),
            crate::events::EventsDomain::test_standin(0xc011),
        );
        let mut births = RetainedJointBirths::new();
        meter_reset(&scene);
        scene
            .real
            .scene
            .coordinator
            .decide_joint_births(&ingested, &foreign, &mut births, |_, _, _, _, _, _| {
                panic!("a refused pass decides before any consume")
            })
            .err()
            .expect("a foreign batch refuses");
        let (registry, instance) = meter_visits(&scene);
        assert!(
            registry <= 64,
            "foreign registry visits {registry} stay trivial over {n} grants"
        );
        assert!(
            instance <= 64,
            "foreign instance visits {instance} stay trivial over {n} grants"
        );
        seen.push((registry, instance));
    }
    assert!(
        seen[1].0 <= seen[0].0 + 64,
        "foreign registry visits do not grow with grants: {seen:?}"
    );
    assert!(
        seen[1].1 <= seen[0].1 + 64,
        "foreign instance visits do not grow with grants: {seen:?}"
    );
}

/// Past-cap re-offers on an unprotected ghost exhaust without
/// scanning: the decline/exhaust/disclose path probes at any
/// grant-map size. (Protected-key declines reach the same
/// no-evict gate the direct `jut_meter` evict twin pins; the
/// scripted scenes never align registry routers with capture
/// routers, so a protected key is unposable here.)
#[test]
fn meter_reoffer_past_cap_visits_stay_bounded() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    let mut seen: Vec<(usize, usize)> = Vec::new();
    for n in [64u64, 4096] {
        let (mut scene, _, _, _) = prepared_birth_originals(1, false, false);
        install_background_grants(&mut scene, n);
        let reoffer = BirthReoffer {
            caller: None,
            image: ImageIdentity {
                task_cookie: 777_777,
                exec_id: 7,
            },
            file: 0,
            reason: "joint_birth_predecessor_first".to_string(),
            transient_pressure: true,
        };
        meter_reset(&scene);
        for _ in 0..4 {
            let coordinator = &mut scene.real.scene.coordinator;
            let mut h0 = scene.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer);
        }
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_birth_funnel()
                .reoffer_exhausted,
            4,
            "four ghost declines exhaust over {n} grants"
        );
        let (registry, instance) = meter_visits(&scene);
        assert!(
            registry <= 128,
            "reoffer registry visits {registry} stay bounded over {n} grants"
        );
        assert!(
            instance <= 128,
            "reoffer instance visits {instance} stay bounded over {n} grants"
        );
        seen.push((registry, instance));
    }
    assert!(
        seen[1].0 <= seen[0].0 + 64,
        "reoffer registry visits do not grow with grants: {seen:?}"
    );
    assert!(
        seen[1].1 <= seen[0].1 + 64,
        "reoffer instance visits do not grow with grants: {seen:?}"
    );
}
