
fn with_genuine_settlement_order(
    late_metadata: bool,
    mut after_observation: impl FnMut(
        &mut CanonicalFanoutScene,
        &mut IngestedJointQuantum,
        JointFeedTarget,
    ) -> bool,
) {
    use crate::semantics_key_use::KeyUseReducer;
    use crate::semantics_objects::{KeyLabel, trace_settlement_for_test};
    use pkcs11_types::CkRv;
    let mut completion_tuples = Vec::new();
    for reverse_end in [false, true] {
        let mut delivery_tuple = None;
        for reverse_delivery in [false, true] {
            let mut fixture = CanonicalFanoutScene::prior_sealed_with_functions(
                1,
                &[
                    "C_CreateObject",
                    "C_GetAttributeValue",
                    "C_SetAttributeValue",
                    "C_DestroyObject",
                    "C_SignInit",
                    "C_SignUpdate",
                    "C_SignFinal",
                ],
            );
            let target = fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feed_targets()
                .min_by_key(JointFeedTarget::id)
                .unwrap();
            let primary = if fixture.births[0].0 == target.caller() {
                std::process::id()
            } else {
                fixture._child.id()
            };
            let peer = if primary == std::process::id() {
                fixture._child.id()
            } else {
                std::process::id()
            };
            let mut wires = Vec::new();
            let mut physical = Vec::new();
            let init_sequence = if late_metadata { 3 } else { 4 };
            {
                let mut pair = |wire: ObservationWire| {
                    let index = wires.len();
                    physical.push((index, false));
                    physical.push((index, true));
                    wires.push(wire);
                };
                pair(observation_wire(
                    &fixture,
                    primary,
                    "create",
                    "C_CreateObject",
                    2,
                ));
                if !late_metadata {
                    pair(observation_wire(
                        &fixture,
                        primary,
                        "metadata",
                        "C_GetAttributeValue",
                        3,
                    ));
                }
            }
            let init_index = wires.len();
            let mut init = observation_wire(&fixture, primary, "init", "C_SignInit", init_sequence);
            let mut independent =
                observation_wire(&fixture, peer, "independent", "C_SignUpdate", 2);
            // Two different retained physical threads/images overlap, while
            // Init still finishes before any dependent metadata mutation.
            let entry = u64::from_le_bytes(init.begin[48..56].try_into().unwrap());
            independent.begin[48..56].copy_from_slice(&(entry + 1).to_le_bytes());
            init.end = end_bytes(
                &init.begin,
                OBJECT_ACTION_ACCESS,
                CkRv::OK.0,
                ENTRY_NS + if reverse_end { 20 } else { 10 },
            );
            independent.end = end_bytes_absent(
                &independent.begin,
                CkRv::OK.0,
                ENTRY_NS + if reverse_end { 9 } else { 19 },
            );
            assert_ne!(&init.begin[8..24], &independent.begin[8..24]);
            wires.push(init);
            wires.push(independent);
            physical.extend([(init_index, false), (init_index + 1, false)]);
            if reverse_end {
                physical.extend([(init_index + 1, true), (init_index, true)]);
            } else {
                physical.extend([(init_index, true), (init_index + 1, true)]);
            }
            let mut sequence = init_sequence + 1;
            if late_metadata {
                let index = wires.len();
                wires.push(observation_wire(
                    &fixture,
                    primary,
                    "metadata",
                    "C_GetAttributeValue",
                    sequence,
                ));
                physical.extend([(index, false), (index, true)]);
                sequence += 1;
            }
            for (label, name) in [
                ("conflict", "C_GetAttributeValue"),
                ("invalidate", "C_SetAttributeValue"),
                ("destroy", "C_DestroyObject"),
                ("reuse", "C_CreateObject"),
                ("replacement_metadata", "C_GetAttributeValue"),
                ("final", "C_SignFinal"),
            ] {
                let index = wires.len();
                wires.push(observation_wire(&fixture, primary, label, name, sequence));
                physical.extend([(index, false), (index, true)]);
                sequence += 1;
            }
            assert_eq!(wires.len(), 10);
            let (mut frame, admissions, base_admission) =
                prepare_wire_frame(&mut fixture, &wires, &physical, reverse_delivery);
            let feeds_before = fixture.feeds();
            let h0 = fixture.scene.real.h0.clone();
            let mut births = NativeFrameBirths {
                h0: &h0,
                attached: &fixture.attached,
                retained: &mut fixture.births,
                seen: Vec::new(),
                unreadable: false,
            };
            let trace = {
                let mut ports = fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_frame_ports(&fixture.scene.producers)
                    .unwrap();
                frame.bind_targets(&ports).unwrap();
                let (progress, trace) =
                    trace_settlement_for_test(target.bootstrap().domain(), || {
                        frame.seal_next(&mut ports, &mut births, &BirthFault)
                    });
                assert_eq!(progress, Ok(QuantumSealProgress::DeliveryReady));
                trace
            };
            assert_eq!(births.seen.len(), 1);
            drop(births);
            let seal = frame
                .active_seal_for_test()
                .expect("borrow the actual retained seal");
            assert_eq!(seal.prefix.domain(), target.bootstrap().domain());
            assert_eq!(seal.prefix.settled().len(), 9);
            assert_eq!(trace.settlements, 1);
            assert_eq!(
                trace.steps.len(),
                18,
                "every real BEGIN and END, including empty effects"
            );
            let conversion_len = seal
                .effects
                .effects
                .len()
                .checked_sub(trace.effects.len())
                .unwrap();
            assert_eq!(&seal.effects.effects[conversion_len..], trace.effects);
            assert_eq!(
                conversion_len, 0,
                "healthy conversion emitted no pre-settlement effects"
            );
            assert_original_replay_partition(seal);
            use crate::semantics_objects::journal::SealReplayPhase;
            assert_eq!(seal.prefix.replay_calls(), seal.prefix.settled());
            assert_eq!(seal.prefix.replay_steps().len(), 38);
            let actual_steps: Vec<_> = seal
                .prefix
                .replay_steps()
                .iter()
                .filter(|step| {
                    matches!(step.phase(), SealReplayPhase::Begin | SealReplayPhase::End)
                })
                .collect();
            assert_eq!(actual_steps.len(), trace.steps.len());
            for (actual, observed) in actual_steps.iter().zip(&trace.steps) {
                let original = seal.prefix.call_for_step(actual).unwrap();
                assert_eq!(original.ticket, observed.call);
                assert_eq!(actual.cut(), Some(observed.cut));
                assert_eq!(actual.phase() == SealReplayPhase::End, observed.terminal);
                assert_eq!(actual.effect_range(), observed.effects.clone());
            }
            assert_eq!(
                seal.prefix
                    .replay_steps()
                    .iter()
                    .filter(|step| step.phase() == SealReplayPhase::Conversion)
                    .count(),
                18,
                "each real conversion stays distinct even when it emits no effects"
            );
            let prefix_base = seal.prefix.frontier_cut() - physical.len() as u64;
            let mut keyuse = KeyUseReducer::new();
            let mut selected = Vec::new();
            for (index, wire) in wires
                .iter()
                .enumerate()
                .filter(|(_, wire)| wire.label != "independent")
            {
                let begin_index = physical
                    .iter()
                    .position(|item| *item == (index, false))
                    .unwrap();
                let end_index = physical
                    .iter()
                    .position(|item| *item == (index, true))
                    .unwrap();
                let begin_cut = prefix_base + begin_index as u64 + 1;
                let end_cut = prefix_base + end_index as u64 + 1;
                let settled = seal
                    .prefix
                    .settled()
                    .iter()
                    .find(|call| call.begin_cut == begin_cut)
                    .unwrap();
                let ts = u64::from_le_bytes(wire.end[24..32].try_into().unwrap());
                let admission = admissions.iter().find(|entry| entry.1 == ts).unwrap().0;
                assert_eq!(settled.key.admission(), admission);
                assert_eq!(settled.end_cut, Some(end_cut));
                let steps: Vec<_> = trace
                    .steps
                    .iter()
                    .filter(|step| step.call == settled.ticket)
                    .collect();
                assert_eq!(steps.len(), 2);
                assert_eq!((steps[0].cut, steps[0].terminal), (begin_cut, false));
                assert_eq!((steps[1].cut, steps[1].terminal), (end_cut, true));
                assert!(steps[0].effects.is_empty());
                let receipts = keyuse.receipts_for_call(
                    seal,
                    settled,
                    fixture.scene.real.scene.coordinator.joint_capture().model(),
                    admission,
                );
                selected.push((wire.label, *settled, steps[1], receipts));
            }
            assert!(trace.steps.windows(2).all(|pair| pair[0].cut < pair[1].cut));
            let find = |label| selected.iter().find(|entry| entry.0 == label).unwrap();
            let create = find("create");
            let old = trace.effects[create.2.effects.clone()]
                .iter()
                .find_map(|effect| match effect {
                    ObjectEffect::Created { call, object, .. } if *call == create.1.ticket => {
                        Some(*object)
                    }
                    _ => None,
                })
                .unwrap();
            let reuse = find("reuse");
            let replacement = trace.effects[reuse.2.effects.clone()]
                .iter()
                .find_map(|effect| match effect {
                    ObjectEffect::Created { call, object, .. } if *call == reuse.1.ticket => {
                        Some(*object)
                    }
                    _ => None,
                })
                .unwrap();
            assert_ne!(old, replacement);
            let init = find("init");
            assert_eq!(init.3.len(), 1);
            let receipt = init.3[0];
            assert_eq!(
                (receipt.key, receipt.input, receipt.position),
                (old, 0, init.1.key.admission())
            );
            assert!(receipt.attribution_valid);
            assert_eq!(
                receipt.label,
                if late_metadata {
                    None
                } else {
                    Some(KeyLabel::Rsa { modulus_bits: 2048 })
                }
            );
            assert_eq!(
                receipt.metadata.established_count(),
                if late_metadata { 0 } else { 3 }
            );
            let conflict = find("conflict");
            assert!(trace.effects[conflict.2.effects.clone()].iter().any(|effect| matches!(effect,
                ObjectEffect::MetadataConflict { call, object, .. } if *call == conflict.1.ticket && *object == old)));
            let invalidation = find("invalidate");
            assert!(
                trace.effects[invalidation.2.effects.clone()]
                    .iter()
                    .any(|effect| matches!(effect,
                ObjectEffect::MetadataInvalidated { object, .. } if *object == old))
            );
            let destroy = find("destroy");
            assert!(trace.effects[destroy.2.effects.clone()].iter().any(|effect| matches!(effect,
                ObjectEffect::Destroyed { call, object } if *call == destroy.1.ticket && *object == old)));
            let final_call = find("final");
            assert!(
                final_call.2.effects.is_empty(),
                "Final still needs its actual empty transition boundary"
            );
            assert!(final_call.3.is_empty());
            assert!(
                init.2.cut < conflict.2.cut
                    && conflict.2.cut < invalidation.2.cut
                    && invalidation.2.cut < destroy.2.cut
                    && destroy.2.cut < reuse.2.cut
                    && reuse.2.cut < final_call.2.cut
            );
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .model()
                    .receipt_snapshot(replacement)
                    .unwrap()
                    .label,
                Some(KeyLabel::Rsa { modulus_bits: 4096 })
            );
            let tuple = (
                init.1.key.admission(),
                init.1.begin_cut,
                init.1.end_cut.unwrap(),
            );
            eprintln!(
                "observation late={late_metadata} reverse_end={reverse_end} reverse_delivery={reverse_delivery}: init={tuple:?}, frozen={:?}, conflict={}, invalidation={} {:?}, destroy={}, reuse={}, final={} {:?}, pre_settlement_effects={conversion_len}",
                receipt.label,
                conflict.2.cut,
                invalidation.2.cut,
                invalidation.2.effects,
                destroy.2.cut,
                reuse.2.cut,
                final_call.2.cut,
                final_call.2.effects,
            );
            let offset = if late_metadata { 1 } else { 2 };
            assert_eq!(tuple.0, base_admission + offset + u64::from(reverse_end));
            if let Some(previous) = delivery_tuple {
                assert_eq!(tuple, previous);
            }
            delivery_tuple = Some(tuple);
            assert_eq!(
                fixture.feeds(),
                feeds_before,
                "observation performs no H9 replay"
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
            if after_observation(&mut fixture, &mut frame, target) {
                fixture.finish_bounded_batch(frame, false);
            }
        }
        completion_tuples.push(delivery_tuple.unwrap());
    }
    assert_eq!(completion_tuples[0].1, completion_tuples[1].1);
    assert_eq!(completion_tuples[0].0 + 1, completion_tuples[1].0);
    assert_eq!(completion_tuples[0].2 + 1, completion_tuples[1].2);
}

fn observe_genuine_settlement_order(late_metadata: bool) {
    with_genuine_settlement_order(late_metadata, |_, _, _| false);
}

#[test]
fn joint_seal_observation_trace_keeps_call_positions() {
    observe_genuine_settlement_order(false);
}

#[test]
fn joint_seal_observation_trace_never_backfills_init() {
    observe_genuine_settlement_order(true);
}

impl CanonicalFanoutScene {
    fn replay_target(&self) -> (JointFeedTarget, u32) {
        let target = self
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_feed_targets()
            .min_by_key(JointFeedTarget::id)
            .unwrap();
        let pid = self
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(target.caller())
            .unwrap()
            .pin()
            .pid();
        (target, pid)
    }

    fn seal_replay_head(
        &mut self,
        frame: &mut IngestedJointQuantum,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) {
        {
            let ports = self
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&self.scene.producers)
                .unwrap();
            frame.bind_targets(&ports).unwrap();
        }
        self.seal_replay_bound_head(frame, fault);
    }

    fn seal_replay_bound_head(
        &mut self,
        frame: &mut IngestedJointQuantum,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) {
        let h0 = self.scene.real.h0.clone();
        let mut births = NativeFrameBirths {
            h0: &h0,
            attached: &self.attached,
            retained: &mut self.births,
            seen: Vec::new(),
            unreadable: false,
        };
        let mut ports = self
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&self.scene.producers)
            .unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, fault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert_eq!(births.seen.len(), 1);
        assert!(
            frame.active_seal_for_test().is_some(),
            "genuine frame must retain the positive"
        );
    }
}

fn with_genuine_prior_terminal(
    reverse_head: bool,
    drive_h9: bool,
    after_seal: impl FnOnce(
        &mut CanonicalFanoutScene,
        &mut IngestedJointQuantum,
        JointFeedTarget,
        crate::semantics_objects::journal::SealedCall,
        crate::semantics_objects::journal::SealedCall,
    ) -> bool,
) {
    use crate::semantics_objects::journal::SealReplayPhase;
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
    let (open, ordinary) = fixture.scene.encoded(
        pid,
        0,
        if drive_h9 {
            "C_SignInit"
        } else {
            "C_SignUpdate"
        },
        2,
    );
    let (held, complete) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let ordinary = if reverse_head {
        // B began first but returns after A. H0 therefore admits A before B,
        // while q2 still emits B's loss span before A's actual settlement END.
        end_bytes_absent(&open, 0, ENTRY_NS + 2_010)
    } else {
        ordinary
    };
    fixture.scene.drain.source_mut().push_record(open.to_vec());
    if !reverse_head {
        fixture
            .scene
            .drain
            .source_mut()
            .push_record(ordinary[24..392].to_vec());
    }
    fixture.scene.drain.source_mut().push_record(held.to_vec());
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(complete.to_vec());
    if reverse_head {
        fixture
            .scene
            .drain
            .source_mut()
            .push_record(ordinary[24..392].to_vec());
    }
    let mut q1 = fixture.audited(2, 2, &BirthFault);
    assert!(
        q1.failure_for_test().is_none(),
        "q1 must have an actual clean audit: {:?}",
        q1.failure_for_test()
    );
    fixture.seal_replay_head(&mut q1, &BirthFault);
    let first = q1.active_seal_for_test().unwrap();
    assert_eq!(first.prefix.domain(), target.bootstrap().domain());
    assert_eq!(first.prefix.settled().len(), 2);
    let old = *first
        .prefix
        .settled()
        .iter()
        .find(|call| call.end_cut.is_some())
        .unwrap();
    let lost = *first
        .prefix
        .settled()
        .iter()
        .find(|call| call.end_cut.is_none())
        .unwrap();
    let loss_bound = first.prefix.frontier_cut() - 4 + if reverse_head { 4 } else { 2 };
    assert_eq!(old.key.admission() < lost.key.admission(), reverse_head);
    assert!(
        first.effects.effects.is_empty(),
        "the real open holds the watermark"
    );
    assert_original_replay_partition(first);
    assert!(
        !first
            .prefix
            .replay_steps()
            .iter()
            .any(|step| step.phase() == SealReplayPhase::End)
    );
    if drive_h9 {
        let feeds = fixture.feeds();
        let roles = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test();
        for _ in 0..8 {
            assert_ne!(
                fixture.deliver_one_work(&mut q1),
                QuantumSealProgress::Complete
            );
        }
        assert_eq!(
            fixture.feeds(),
            feeds,
            "no actual End or subject-bound loss yet"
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
    }
    fixture.scene.assert_claims(&[]);
    let before_feeds = fixture.feeds();
    let before_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(before_roles[..4], [0, 2, 2, 2]);

    let image = fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .get(target.caller())
        .unwrap()
        .image();
    let mut abandon = abandon_bytes(
        u64::from(pid),
        2,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        (image.task_cookie, image.exec_id),
    );
    abandon[24..32].copy_from_slice(&open[24..32]);
    abandon[48..52].copy_from_slice(&open[104..108]);
    abandon[56..64].copy_from_slice(&open[48..56]);
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(abandon.to_vec());
    let mut q2 = fixture.audited(0, 0, &BirthFault);
    assert!(
        q2.failure_for_test().is_none(),
        "q2 bounded ABANDON must preserve resource custody: {:?}",
        q2.failure_for_test()
    );
    fixture.seal_replay_head(&mut q2, &BirthFault);
    let second = q2.active_seal_for_test().unwrap();
    assert_eq!(
        second.prefix.settled().len(),
        1,
        "legacy delta stays unchanged"
    );
    assert!(second.prefix.settled()[0].abandoned);
    assert_eq!(second.prefix.replay_calls().len(), 2);
    assert_eq!(
        second.prefix.replay_calls()[1],
        old,
        "capture the retained original before prune"
    );
    assert_original_replay_partition(second);
    for foreign in q1.active_seal_for_test().unwrap().prefix.replay_steps() {
        assert!(second.prefix.call_for_step(foreign).is_none());
        assert!(second.effects_for_step(foreign).is_none());
    }
    let conversion = second
        .prefix
        .replay_steps()
        .iter()
        .find(|step| step.phase() == SealReplayPhase::BoundedLoss)
        .unwrap();
    assert!(!conversion.effect_range().is_empty());
    let loss_call = second.prefix.call_for_step(conversion).unwrap();
    assert_eq!((loss_call.key, loss_call.ticket), (lost.key, lost.ticket));
    assert!(loss_call.abandoned && loss_call.end_cut.is_none());
    assert_eq!(conversion.cut(), Some(loss_bound));
    assert!(
        second
            .effects_for_step(conversion)
            .unwrap()
            .iter()
            .any(|effect| matches!(
                effect,
                ObjectEffect::Retired {
                    reason: ObjectGap::OutcomeLost,
                    ..
                }
            ))
    );
    let terminal: Vec<_> = second
        .prefix
        .replay_steps()
        .iter()
        .filter(|step| step.phase() == SealReplayPhase::End)
        .collect();
    assert_eq!(
        terminal.len(),
        1,
        "only the different complete original actually settles"
    );
    assert_eq!(second.prefix.call_for_step(terminal[0]), Some(&old));
    assert_eq!(terminal[0].cut(), old.end_cut);
    assert!(
        second
            .effects_for_step(terminal[0])
            .unwrap()
            .iter()
            .any(|effect| matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::BootstrapUnproven
                }
            ))
    );
    assert!(
        !second.effects.effects.iter().any(|effect| matches!(effect,
        ObjectEffect::Referenced { call, .. } if *call == old.ticket)),
        "conversion loss cannot fabricate a qualified receipt"
    );
    assert_eq!(
        fixture.feeds(),
        before_feeds,
        "representation activates no H9 replay"
    );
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
        [0, 0, 0, 2]
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (3, false)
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
    if after_seal(&mut fixture, &mut q2, target, old, lost) {
        fixture.finish_bounded_batch(q2, false);
    }
}

/// Stage one effect-free (`C_SignUpdate`) unbounded abandonment whose
/// ordinary return reports `rv`, plus one healthy `C_SignInit` pair, on the
/// production frame. `converted` stages the abandonment one quantum after
/// the BEGIN converted (that first frame is sealed here); otherwise BEGIN,
/// return and abandonment share one quantum. Returns the audited, unsealed
/// frame carrying the abandonment and the target key's proof.
fn stage_neutral_abandonment(
    converted: bool,
    rv: u64,
) -> (
    CanonicalFanoutScene,
    IngestedJointQuantum,
    crate::semantics_objects::journal::JournalDomainProof,
) {
    use crate::semantics_objects::journal::tests::abandon_bytes;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, pid) = fixture.replay_target();
    let proof = target.bootstrap().proof();
    let (open, ordinary) = fixture.scene.encoded_with_rv(pid, 0, "C_SignUpdate", 2, rv);
    let (held, complete) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let image = fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .get(target.caller())
        .unwrap()
        .image();
    let mut abandon = abandon_bytes(
        u64::from(pid),
        2,
        JOURNAL_REASON_EXEC_EXIT,
        (image.task_cookie, image.exec_id),
    );
    abandon[24..32].copy_from_slice(&open[24..32]);
    abandon[48..52].copy_from_slice(&open[104..108]);
    abandon[56..64].copy_from_slice(&open[48..56]);
    let source = fixture.scene.drain.source_mut();
    source.push_record(open.to_vec());
    source.push_record(ordinary[24..392].to_vec());
    if !converted {
        source.push_record(abandon.to_vec());
    }
    source.push_record(held.to_vec());
    source.push_record(complete.to_vec());
    let mut frame = fixture.audited(2, 2, &BirthFault);
    assert!(
        frame.failure_for_test().is_none(),
        "clean audit: {:?}",
        frame.failure_for_test()
    );
    if converted {
        fixture.seal_replay_head(&mut frame, &BirthFault);
        fixture
            .scene
            .drain
            .source_mut()
            .push_record(abandon.to_vec());
        frame = fixture.audited(0, 0, &BirthFault);
        assert!(
            frame.failure_for_test().is_none(),
            "clean audit: {:?}",
            frame.failure_for_test()
        );
    }
    (fixture, frame, proof)
}
