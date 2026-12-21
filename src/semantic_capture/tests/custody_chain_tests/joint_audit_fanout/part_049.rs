
fn first_pending_h3_without_joint_head() -> ZeroHeadPendingScene {
    let (held, subset) = HeldProviders::with_attachment(
        1,
        &[
            "C_GetSessionInfo",
            "C_SignInit",
            "C_SignUpdate",
            "C_SignFinal",
        ],
    );
    let mut scene = JointScene::from_held(held, Some(subset));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let a = std::process::id();
    scene.bind(
        a,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        &[0],
    );
    // The actual ordinary allowlisted GetSessionInfo establishes the native
    // Session association on direct S1. It has no journal invocation, grants
    // no birth, and is proved irrelevant before its original raw is disposed.
    let mut quiet = scene.encoded(a, 0, "C_GetSessionInfo", 1).1;
    // Ordinary synchronous CALL uses the real producer's no-async-target
    // sentinel. Canonical admission, never this scalar, proves irrelevance.
    quiet[24 + 108..24 + 112].copy_from_slice(&u32::MAX.to_le_bytes());
    scene
        .drain
        .source_mut()
        .push_record(quiet[24..392].to_vec());
    let mut raw = scene.prepare(1);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .unwrap()
        .clone();
    assert_eq!(input.s1_facts().function, "C_GetSessionInfo");
    raw.classify_ordinary(&input).unwrap();
    let grant = SessionDrainGrant::observe(&scene.producers, &input).unwrap();
    let owner = scene.real.scene.coordinator.joint_capture_mut();
    owner.adapter_mut().bind_admitted_key(&input).unwrap();
    owner.adapter_mut().bind_session_drain(&grant).unwrap();
    let disposed = raw
        .dispose_without_ingest(
            owner,
            &scene.producers,
            crate::semantics_objects::journal::joint_driver::RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("actual quiet direct-S1 raw: {reason:?}"));
    assert!(disposed.failure().is_none());
    scene.real.scene.coordinator.dispose_prepared_claims_s1();
    assert!(
        scene
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        !scene
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&scene.real.lane)
    );
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feed_targets()
            .count(),
        0
    );
    assert_eq!(scene.real.scene.coordinator.reference_h3_audit_state().0, 0);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .fault_baseline_for_test(),
        None
    );
    drop(disposed);

    let child = OwnedStoppedChild::new();
    let image = ImageIdentity {
        task_cookie: 73,
        exec_id: 0,
    };
    let caller = scene.real.bind(child.id(), image, 0);
    scene.push(child.id(), 0, "C_SignInit", 1);
    let mut raw = scene.collect_with_fault(&BirthFault);
    let first = {
        let mut h0 = scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        io.script.fail_cookie = Some(image.task_cookie);
        let first = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(first.calls().count(), 0);
        assert_eq!(first.awaiting_floor(), Some(2));
        first
    };
    let batch =
        SemanticBatch::from_tick_report(scene.real.lane.domain(), first, Vec::new(), now_ns())
            .unwrap();
    {
        let mut h0 = scene.real.h0.0.borrow_mut();
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *h0;
        io.script.fail_cookie = None;
        let mut completed = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(completed.calls().next().unwrap().position(), Some(2));
        assert_eq!(completed.awaiting_floor(), None);
        assert_eq!(stash_refresh_report(stash, &mut completed).1, 0);
    }
    let coordinator = &mut scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(batch);
    coordinator
        .prepare_staged_semantic_batch(&mut scene.real.lane, None)
        .unwrap();
    assert_eq!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .count(),
        0
    );
    let ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &scene.producers,
            &grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("actual no-head pending original: {reason:?}"));
    assert!(
        coordinator
            .claim_next_prepared_admission(&scene.producers, &ingested)
            .unwrap()
            .is_none()
    );
    assert!(!coordinator.stage_next_prepared_admission(false, true));
    assert!(coordinator.finish_prepared_semantic_batch(&scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    let attached = attachment(&mut scene);
    let published_before = crate::inventory_present::Presentation::capture(
        &scene.real.scene.coordinator,
        "system",
        1,
        2,
        1,
    );
    let mut fixture = CanonicalFanoutScene {
        scene,
        attached,
        births: Vec::new(),
        grant,
        published_before,
        _child: child,
    };
    let frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    assert_eq!(
        frame.failure_for_test().unwrap().gap,
        crate::semantics_objects::journal::JournalGap::H3Pending
    );
    assert!(matches!(
        frame.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 1,
            pending_floor: Some(2),
        }
    ));
    ZeroHeadPendingScene {
        fixture,
        frame,
        caller,
        image,
    }
}

#[test]
fn joint_zero_head_pending_h3_requires_original_continuation_and_keeps_fault_prefix() {
    for changed_fault in [false, true] {
        let ZeroHeadPendingScene {
            mut fixture,
            mut frame,
            caller,
            image,
        } = first_pending_h3_without_joint_head();
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feed_targets()
                .count(),
            0
        );
        let owner = fixture.scene.real.scene.coordinator.joint_capture();
        let starts = owner.adapter().retained_starts_for_test();
        let claims = owner.adapter().invocation_claims_for_test();
        let roles = owner.ledger().roles_for_test();
        assert_eq!(starts.len(), 1);
        assert_eq!(claims.0, 0);
        assert_eq!(roles[..4], [0, 1, 0, 0]);
        assert_eq!(owner.adapter().fault_baseline_for_test(), None);
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            frame.bind_targets(&ports).unwrap();
            let (same, reason) = frame.finish_frame(&mut ports).err().expect(
                "zero eligible heads do not forgive actual pending H3 or its native prefix",
            );
            assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
            frame = same;
        }
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .fault_baseline_for_test(),
            None,
            "generic refusal preserves the first native baseline"
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test(),
            roles
        );
        let retained_outcomes = fixture.scene.real.h0.0.borrow_mut().stash.take_outcomes();
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            let (same, reason) = frame
                .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
                .err()
                .expect("a zero-head finish still needs actual stash ownership");
            assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
            frame = same;
        }
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .fault_baseline_for_test(),
            None
        );
        assert_eq!(
            fixture
                .scene
                .real
                .h0
                .0
                .borrow_mut()
                .stash
                .push_all(Vec::new(), retained_outcomes),
            0
        );
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            // Explicit disposal must revalidate the actual owner even when
            // no domain consumer needed a separate defer operation.
            frame
                .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
                .unwrap_or_else(|(_, reason)| {
                    panic!("actual zero-head continuation progresses: {reason:?}")
                });
        }
        let owner = fixture.scene.real.scene.coordinator.joint_capture();
        assert_eq!(owner.adapter().retained_starts_for_test(), starts);
        assert_eq!(owner.adapter().invocation_claims_for_test(), claims);
        assert_eq!(owner.ledger().roles_for_test(), roles);
        assert_eq!(owner.adapter().fault_baseline_for_test(), Some(0));
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_audit_state(),
            (1, false)
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_acknowledged_below(),
            0
        );
        struct NextFault(bool);
        impl crate::semantics_objects::journal::FaultEpoch for NextFault {
            fn fault_epoch(
                &self,
            ) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
                Ok(u64::from(self.0))
            }
        }
        fixture
            .scene
            .real
            .h0
            .0
            .borrow_mut()
            .io
            .script
            .last_health
            .fault = u64::from(changed_fault);
        let fault = NextFault(changed_fault);
        let raw = fixture.scene.collect_with_fault(&fault);
        fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = fixture.scene.real.tick();
        if !changed_fault {
            fixture
                .scene
                .admit_providers(fixture._child.id(), caller, &[0]);
        }
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        coordinator.stage_semantic_batch(batch);
        coordinator
            .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
            .unwrap();
        let admitted = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].h0_ordinal(), 2);
        let current = coordinator.take_prepared_current_for_birth_test().unwrap();
        let raw = fixture
            .scene
            .real
            .h0
            .0
            .borrow_mut()
            .collected
            .take()
            .unwrap();
        let ingested = raw
            .ingest(
                coordinator.joint_capture_mut().adapter_mut(),
                &fixture.scene.producers,
                &fixture.grant,
            )
            .unwrap_or_else(|(_, reason)| panic!("actual zero-head q2: {reason:?}"));
        let mut q2_proof = None;
        while let Some((ordinal, proof)) = coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
        {
            let owner = coordinator.joint_capture();
            assert_eq!(owner.adapter().retained_starts_for_test(), starts);
            assert_eq!(ordinal, 2);
            let proof = proof.expect("the same retained original claims before audit");
            assert_eq!(
                owner.adapter().invocation_claims_for_test(),
                (1, vec![(2, proof)])
            );
            assert_eq!(owner.ledger().roles_for_test()[..4], [0, 1, 0, 0]);
            assert!(q2_proof.replace(proof).is_none());
        }
        let proof = q2_proof.expect("the original is claimed exactly once in either arm");
        while coordinator.stage_next_prepared_admission(false, true) {}
        assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
        // A retained claim corroborates the original before the collection
        // audit. Only the healthy arm may establish birth and a Joint feed.
        if !changed_fault {
            let original_new = current
                .into_iter()
                .find(|receipt| receipt.image() == image)
                .unwrap();
            fixture.retain_collected_birth(&admitted[0], original_new, proof);
        }
        fixture
            .scene
            .real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
            .unwrap();
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .fault_baseline_for_test(),
            Some(0),
            "claiming and staging never forgive the original native prefix"
        );
        let mut q2 = acquire(&mut fixture.scene, ingested, &fixture.attached, &fault);
        if changed_fault {
            assert!(
                q2.failure_for_test().is_none(),
                "the changed fault absorbs instead of voiding q2"
            );
            let diagnosis = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .joint_void_diagnosis();
            assert_eq!(
                (
                    diagnosis.audit_fault_absorbed_chain,
                    diagnosis.audit_fault_absorbed_reread,
                    diagnosis.void_audit
                ),
                (1, 0, 0),
                "the changed fault absorbs as chain without voiding"
            );
            assert!(fixture.births.is_empty());
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .joint_feed_targets()
                    .count(),
                0
            );
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .reference_h3_audit_state(),
                (2, false)
            );
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .reference_h3_acknowledged_below(),
                0
            );
            continue;
        }
        assert!(q2.failure_for_test().is_none());
        let h0 = fixture.scene.real.h0.clone();
        let mut births = NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: false,
        };
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            q2.bind_targets(&ports).unwrap();
            assert_eq!(
                q2.seal_next(&mut ports, &mut births, &fault),
                Ok(QuantumSealProgress::DeliveryReady)
            );
            assert_eq!(
                q2.deliver_next(&mut ports),
                Ok(QuantumSealProgress::Complete)
            );
            q2.finish_frame(&mut ports).unwrap_or_else(|(_, reason)| {
                panic!("actual first useful domain settles: {reason:?}")
            });
        }
        drop(births);
        let target = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feed_targets()
            .next()
            .unwrap();
        assert_eq!(target.caller(), caller);
        assert!(fixture.feeds().iter().any(|feed| feed.caller == caller
            && !feed.fallback
            && feed.reduced == 1
            && feed.staged == 0));
        fixture.scene.assert_claims(&[]);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test()[..4],
            [0, 0, 0, 0]
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_audit_state(),
            (2, false)
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_acknowledged_below(),
            0
        );
    }
}

/// The same actual collector, owner, model and frame used above; this gate
/// observes conversion only. Multi-call H9 delivery deliberately stays held.
struct ObservationWire {
    label: &'static str,
    begin: [u8; 224],
    end: [u8; 632],
}

/// An omitted empty transition, a guessed call index, or a reordered effect
/// range must fail at the same original seal H9 will eventually borrow.
fn assert_original_replay_partition(seal: &crate::semantics_objects::journal::SealSuccess) {
    use crate::semantics_objects::journal::SealReplayPhase;
    let mut next = 0;
    for step in seal.prefix.replay_steps() {
        let range = step.effect_range();
        assert_eq!(range.start, next, "steps partition the original buffer");
        assert!(range.end >= range.start && range.end <= seal.effects.effects.len());
        let original = &seal.effects.effects[range.clone()];
        let borrowed = seal.effects_for_step(step).unwrap();
        assert_eq!(borrowed, original);
        assert_eq!(borrowed.as_ptr(), original.as_ptr(), "no cloned facts");
        if matches!(
            step.phase(),
            SealReplayPhase::Begin
                | SealReplayPhase::End
                | SealReplayPhase::BoundedLoss
                | SealReplayPhase::CallLoss
        ) {
            let call = seal
                .prefix
                .call_for_step(step)
                .expect("original call index");
            assert!(seal.prefix.replay_calls().contains(call));
            if matches!(
                step.phase(),
                SealReplayPhase::BoundedLoss | SealReplayPhase::CallLoss
            ) {
                assert!(call.abandoned && call.end_cut.is_none());
                assert!(step.cut().is_some(), "actual loss subject cut");
            } else {
                assert_eq!(
                    step.cut(),
                    if step.phase() == SealReplayPhase::End {
                        call.end_cut
                    } else {
                        Some(call.begin_cut)
                    }
                );
            }
        } else {
            assert!(seal.prefix.call_for_step(step).is_none());
        }
        next = range.end;
    }
    assert_eq!(next, seal.effects.effects.len());
}

fn observation_wire(
    fixture: &CanonicalFanoutScene,
    pid: u32,
    label: &'static str,
    function: &'static str,
    sequence: u64,
) -> ObservationWire {
    use crate::semantics_objects::journal::tests::{end_bytes_getattr, end_bytes_result};
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY, OBJECT_ACTION_SET,
    };
    let (mut begin, _) = fixture.scene.encoded(pid, 0, function, sequence);
    // A fresh handle, distinct from both prior-sealed fixture objects. The
    // END builders copy this exact original argument/status into their tails.
    if matches!(
        function,
        "C_SignInit" | "C_GetAttributeValue" | "C_SetAttributeValue" | "C_DestroyObject"
    ) {
        begin[88..96].copy_from_slice(&0x5151u64.to_le_bytes());
        begin[126] = 1;
    }
    let end = match function {
        "C_CreateObject" => {
            end_bytes_result(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 10, 0x5151)
        }
        "C_GetAttributeValue" => end_bytes_getattr(
            &begin,
            0,
            ENTRY_NS + 10,
            &[
                (1, 1, 3),
                (2, 1, 0),
                (5, 1, if label == "metadata" { 2048 } else { 4096 }),
            ],
        ),
        "C_SetAttributeValue" => end_bytes(&begin, OBJECT_ACTION_SET, 0, ENTRY_NS + 10),
        "C_DestroyObject" => end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 10),
        "C_SignInit" => end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 10),
        _ => end_bytes_absent(&begin, 0, ENTRY_NS + 10),
    };
    ObservationWire { label, begin, end }
}

/// Route these exact physical originals through the existing H0 validator,
/// sorted admission handoff, raw owner, claims and one real collection audit.
fn prepare_wire_frame(
    fixture: &mut CanonicalFanoutScene,
    wires: &[ObservationWire],
    physical: &[(usize, bool)],
    reverse_delivery: bool,
) -> (IngestedJointQuantum, Vec<(u64, u64)>, u64) {
    for (index, terminal) in physical {
        fixture.scene.drain.source_mut().push_record(if *terminal {
            wires[*index].end.to_vec()
        } else {
            wires[*index].begin.to_vec()
        });
    }
    let mut raw = fixture.scene.collect_with_fault(&BirthFault);
    let mut report = {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        capture.tick_collected_with(io, &mut raw).unwrap()
    };
    assert_eq!(report.calls().count(), wires.len());
    assert_eq!(report.awaiting_floor(), None);
    assert_eq!(report.shed_floor(), None);
    let originals: Vec<_> = report
        .calls()
        .map(|call| {
            (
                call.position().unwrap(),
                call.collected_origin().unwrap(),
                call.record().event.ts_ns,
            )
        })
        .collect();
    let base_admission = originals.iter().map(|entry| entry.0).min().unwrap();
    let watermark = report.allocated_below();
    if reverse_delivery {
        let mut original_outcomes = report.take_outcomes();
        original_outcomes.reverse();
        assert_eq!(report.merge_stashed_outcomes(original_outcomes), 0);
    }
    let mut after: Vec<_> = report
        .calls()
        .map(|call| {
            (
                call.position().unwrap(),
                call.collected_origin().unwrap(),
                call.record().event.ts_ns,
            )
        })
        .collect();
    after.sort_by_key(|entry| entry.0);
    let mut before = originals;
    before.sort_by_key(|entry| entry.0);
    assert_eq!(after, before, "delivery never remints original H0 identity");
    assert_eq!(report.allocated_below(), watermark);
    let batch = SemanticBatch::from_tick_report(
        fixture.scene.real.lane.domain(),
        report,
        Vec::new(),
        now_ns(),
    )
    .unwrap();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(batch);
    coordinator
        .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
        .unwrap();
    let admissions: Vec<_> = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .map(|input| (input.h0_ordinal(), input.s1_facts().ts_ns))
        .collect();
    assert_eq!(
        admissions.iter().map(|entry| entry.0).collect::<Vec<_>>(),
        (base_admission..watermark).collect::<Vec<_>>()
    );
    let ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original observation raw: {reason:?}"));
    assert_eq!(
        claim_and_finish(&mut fixture.scene, &ingested).len(),
        wires.len()
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    assert!(frame.failure_for_test().is_none());
    (frame, admissions, base_admission)
}
