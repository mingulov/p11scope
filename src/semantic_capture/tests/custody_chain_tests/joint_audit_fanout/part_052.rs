
impl CanonicalFanoutScene {
    fn s1_counts(&self, id: RegistryInstanceId) -> (u64, u64, u64, u64, usize) {
        let s1 = self
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .unwrap()
            .semantics
            .as_ref()
            .unwrap();
        (
            s1.calls(),
            s1.started(),
            s1.completed(),
            s1.unknown(),
            s1.active_summary()
                .iter()
                .map(|entry| entry.2 as usize)
                .sum(),
        )
    }

    /// A service slice has ONE work unit shared by every selected consumer.
    /// Reductions/disposals cannot each receive a fresh per-feed allowance.
    fn deliver_one_work(&mut self, frame: &mut IngestedJointQuantum) -> QuantumSealProgress {
        let before: u64 = self
            .feeds()
            .iter()
            .map(|feed| feed.reduced + feed.disposed)
            .sum();
        let audit = self.scene.real.scene.coordinator.reference_h3_audit_state();
        let ack = self
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below();
        let mut remaining = 1;
        let progress = {
            let mut ports = self
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&self.scene.producers)
                .unwrap();
            let mut diagnosis =
                crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
            frame
                .deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis)
                .unwrap()
        };
        let after: u64 = self
            .feeds()
            .iter()
            .map(|feed| feed.reduced + feed.disposed)
            .sum();
        assert!(
            after >= before && after - before <= 1,
            "one shared service unit"
        );
        if after != before {
            assert_eq!(remaining, 0, "a terminal disposition is charged work");
        }
        assert!(remaining <= 1);
        assert_eq!(
            self.scene.real.scene.coordinator.reference_h3_audit_state(),
            audit,
            "a yielded/retried delivery never takes H3 again"
        );
        assert_eq!(
            self.scene
                .real
                .scene
                .coordinator
                .reference_h3_acknowledged_below(),
            ack,
            "no acknowledgement while an original result is retained"
        );
        progress
    }

    fn seal_selected_for_batch(&mut self, frame: &mut IngestedJointQuantum, unreadable: bool) {
        let h0 = self.scene.real.h0.clone();
        let mut births = NativeFrameBirths {
            h0: &h0,
            attached: &self.attached,
            retained: &mut self.births,
            seen: Vec::new(),
            unreadable,
        };
        let mut ports = self
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&self.scene.producers)
            .unwrap();
        assert!(matches!(
            frame
                .seal_next(&mut ports, &mut births, &BirthFault)
                .unwrap(),
            QuantumSealProgress::DeliveryReady | QuantumSealProgress::Complete
        ));
        assert!(births.seen.len() <= 1);
    }

    fn finish_bounded_batch(&mut self, mut frame: IngestedJointQuantum, unreadable: bool) {
        let mut complete = false;
        // This fixture has fewer than 128 original transitions/effects. The
        // finite guard catches a hidden head/cursor deadlock, not slow I/O.
        for _ in 0..256 {
            self.seal_selected_for_batch(&mut frame, unreadable);
            if self.deliver_one_work(&mut frame) == QuantumSealProgress::Complete {
                complete = true;
                break;
            }
        }
        assert!(
            complete,
            "every exact original must reach a terminal disposition"
        );
        let feeds = self.feeds();
        assert_eq!(
            self.deliver_one_work(&mut frame),
            QuantumSealProgress::Complete
        );
        assert_eq!(
            self.feeds(),
            feeds,
            "a completed frame never replays/disposes twice"
        );
        let mut ports = self
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&self.scene.producers)
            .unwrap();
        frame
            .finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("bounded consumers remain: {reason:?}"));
        self.scene.assert_claims(&[]);
        assert_eq!(
            self.scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test()[..4],
            [0, 0, 0, 0]
        );
    }
}

/// Catches the old multi-call hold, prefix-only redemption, unbounded per-feed
/// work, and replacing an original admission with an equal-shaped Update.
#[test]
fn key_operation_joint_batch_replays_exact_order() {
    for reverse_end in [false, true] {
        for reverse_delivery in [false, true] {
            let mut fixture = CanonicalFanoutScene::prior_sealed();
            let (target, primary) = fixture.replay_target();
            let peer = if primary == std::process::id() {
                fixture._child.id()
            } else {
                std::process::id()
            };
            let before = fixture.feeds();
            let before_s1 = fixture.s1_counts(target.id());
            let mut wires = Vec::new();
            let mut physical = Vec::new();
            for (offset, function) in [
                "C_CreateObject",
                "C_SignInit",
                "C_SignUpdate",
                "C_SignUpdate",
                "C_SignFinal",
            ]
            .into_iter()
            .enumerate()
            {
                let first = wires.len();
                for pid in [primary, peer] {
                    wires.push(observation_wire(
                        &fixture,
                        pid,
                        "batch",
                        function,
                        offset as u64 + 2,
                    ));
                }
                physical.extend([(first, false), (first + 1, false)]);
                physical.extend(if reverse_end {
                    [(first + 1, true), (first, true)]
                } else {
                    [(first, true), (first + 1, true)]
                });
            }
            let (mut frame, admissions, _) =
                prepare_wire_frame(&mut fixture, &wires, &physical, reverse_delivery);
            assert_eq!(admissions.len(), 10);
            fixture.seal_replay_head(&mut frame, &BirthFault);
            let seal = frame.active_seal_for_test().unwrap();
            assert_original_replay_partition(seal);
            assert_eq!(seal.prefix.replay_calls().len(), 5);
            assert_eq!(
                seal.prefix
                    .replay_steps()
                    .iter()
                    .filter(|step| step.phase()
                        == crate::semantics_objects::journal::SealReplayPhase::End)
                    .count(),
                5
            );
            let mut original = seal
                .prefix
                .replay_calls()
                .iter()
                .map(|call| (call.key.admission(), call.function))
                .collect::<Vec<_>>();
            original.sort_unstable_by_key(|call| call.0);
            assert_eq!(
                original.iter().map(|call| call.1).collect::<Vec<_>>(),
                [
                    "C_CreateObject",
                    "C_SignInit",
                    "C_SignUpdate",
                    "C_SignUpdate",
                    "C_SignFinal"
                ]
                .map(function_id)
            );
            assert!(original.windows(2).all(|pair| pair[0].0 < pair[1].0));
            let base = before
                .iter()
                .find(|feed| feed.id == target.id())
                .unwrap()
                .reduced;
            let mut done = false;
            for _ in 0..128 {
                fixture.deliver_one_work(&mut frame);
                let feed = fixture
                    .feeds()
                    .into_iter()
                    .find(|feed| feed.id == target.id())
                    .unwrap();
                let n = feed.reduced - base;
                let counts = fixture.s1_counts(target.id());
                assert_eq!(
                    counts.0 - before_s1.0,
                    n,
                    "only the next original enters S1"
                );
                assert_eq!(counts.1 - before_s1.1, u64::from(n >= 2));
                assert_eq!(counts.2 - before_s1.2, u64::from(n == 5));
                assert_eq!(counts.3, before_s1.3);
                assert_eq!(counts.4, usize::from((2..5).contains(&n)));
                assert_eq!(feed.disposed, 0);
                if n == 5 {
                    assert_eq!(feed.staged, 0);
                    done = true;
                    break;
                }
            }
            assert!(
                done,
                "the genuine five-call prefix must progress with budget one"
            );
            let delivered = fixture.feeds();
            fixture.deliver_one_work(&mut frame);
            assert_eq!(
                fixture.feeds(),
                delivered,
                "retry of consumed original table is inert"
            );
            fixture.finish_bounded_batch(frame, false);
            for feed in fixture.feeds() {
                let original = before.iter().find(|old| old.id == feed.id).unwrap();
                assert_eq!(
                    (feed.reduced - original.reduced, feed.disposed, feed.staged),
                    (5, 0, 0)
                );
                assert!(!feed.fallback && !feed.degraded);
            }
        }
    }
}

/// Catches applying the batch's final invalidations before Init, relabeling
/// from the current replacement object, or losing an empty Final boundary.
#[test]
fn key_operation_joint_batch_receipts_keep_observation_time() {
    for late_metadata in [false, true] {
        with_genuine_settlement_order(late_metadata, |fixture, frame, target| {
            let seal = frame.active_seal_for_test().unwrap();
            let mut calls = seal.prefix.replay_calls().to_vec();
            calls.sort_unstable_by_key(|call| call.key.admission());
            let init_rank = calls
                .iter()
                .position(|call| call.function == function_id("C_SignInit"))
                .unwrap() as u64
                + 1;
            let before = fixture
                .feeds()
                .into_iter()
                .find(|feed| feed.id == target.id())
                .unwrap()
                .reduced;
            let mut saw_init = false;
            let mut saw_retirement = false;
            let mut done = false;
            for _ in 0..192 {
                fixture.deliver_one_work(frame);
                let feed = fixture
                    .feeds()
                    .into_iter()
                    .find(|feed| feed.id == target.id())
                    .unwrap();
                let keyuse = fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .keyuse_for_test();
                let buckets: Vec<_> = keyuse
                    .aggregates()
                    .iter()
                    .filter(|(key, _)| key.instance == target.id())
                    .collect();
                assert!(
                    buckets.iter().all(|(key, _)| key.metadata != "rsa_4096"),
                    "later replacement metadata cannot label the original use"
                );
                if !saw_init && feed.reduced - before == init_rank {
                    saw_init = true;
                    if late_metadata {
                        // The proved key rows under the honest
                        // `unknown` label; later metadata never
                        // backfills the Init's snapshot.
                        assert_eq!(buckets.len(), 1);
                        assert_eq!(
                            buckets[0].0.metadata, "unknown",
                            "metadata learned later never backfills Init"
                        );
                    } else {
                        assert_eq!(buckets.len(), 1);
                        assert_eq!(buckets[0].0.metadata, "rsa_2048");
                        assert_eq!(
                            (
                                buckets[0].1.started,
                                buckets[0].1.active,
                                buckets[0].1.key_join_lost
                            ),
                            (1, 1, 0)
                        );
                    }
                }
                if buckets
                    .iter()
                    .any(|(_, counters)| counters.key_join_lost != 0)
                {
                    assert!(saw_init, "the original Init must precede its invalidation");
                    saw_retirement = true;
                    assert_eq!((buckets[0].1.active, buckets[0].1.key_join_lost), (0, 1));
                }
                if feed.reduced - before == 9 {
                    assert_eq!(feed.staged, 0);
                    assert_eq!(
                        keyuse
                            .open()
                            .keys()
                            .filter(|(instance, _)| *instance == target.id())
                            .count(),
                        0
                    );
                    done = true;
                    break;
                }
            }
            assert!(done && saw_init);
            // Both twins hold a proved bucket (rsa_2048, or `unknown`
            // when metadata arrives later), so both see the retirement.
            assert!(saw_retirement);
            // The oracle above already checked the actual object is now
            // RSA4096; replay must retain the earlier frozen label instead.
            true
        });
    }
}

/// Catches spending a fresh H3 for feed two, switching to S1Only before its
/// suffix is disposed, or replaying the same retained head on budget retry.
#[test]
fn key_operation_two_feeds_share_audited_fallback_once() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    for (offset, function) in ["C_SignInit", "C_SignUpdate", "C_SignFinal"]
        .into_iter()
        .enumerate()
    {
        fixture.push_two(function, offset as u64 + 2);
    }
    let mut frame = fixture.audited(6, 6, &BirthFault);
    assert!(matches!(
        frame.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 8,
            pending_floor: None
        }
    ));
    let before = fixture.feeds();
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    }
    for _ in 0..128 {
        fixture.seal_selected_for_batch(&mut frame, true);
        let progress = fixture.deliver_one_work(&mut frame);
        for feed in fixture.feeds() {
            let start = before.iter().find(|old| old.id == feed.id).unwrap();
            assert_eq!(feed.reduced - start.reduced + feed.staged as u64, 3);
            assert_eq!(feed.disposed, 0);
            assert_eq!(
                feed.fallback,
                feed.staged == 0,
                "mode changes only after that feed's entire original suffix"
            );
            assert!(!feed.degraded);
        }
        if progress == QuantumSealProgress::Complete {
            break;
        }
    }
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.staged == 0 && feed.fallback)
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
    fixture.finish_bounded_batch(frame, true);
    for feed in fixture.feeds() {
        assert_eq!(fixture.s1_counts(feed.id), (4, 1, 1, 0, 0));
    }
}

/// Catches inferring a terminal from table.abandoned, disposing an equal-shaped
/// sibling, or blocking A forever behind the earlier-emitted loss span of B.
#[test]
fn key_operation_joint_batch_bounded_loss_keeps_exact_admission_head() {
    for reverse_head in [false, true] {
        with_genuine_prior_terminal(
            reverse_head,
            true,
            |fixture, frame, target, complete, lost| {
                assert_eq!(
                    complete.function, lost.function,
                    "same-shaped distinct originals"
                );
                assert_ne!(complete.key, lost.key);
                assert_ne!(complete.ticket, lost.ticket);
                let seal = frame.active_seal_for_test().unwrap();
                use crate::semantics_objects::journal::SealReplayPhase;
                let loss_index = seal
                    .prefix
                    .replay_steps()
                    .iter()
                    .position(|step| step.phase() == SealReplayPhase::BoundedLoss)
                    .unwrap();
                let end_index = seal
                    .prefix
                    .replay_steps()
                    .iter()
                    .position(|step| step.phase() == SealReplayPhase::End)
                    .unwrap();
                assert!(loss_index < end_index);
                assert_eq!(
                    complete.key.admission() < lost.key.admission(),
                    reverse_head
                );
                assert!(!seal.effects.effects.iter().any(|effect| matches!(effect,
                ObjectEffect::Referenced { call, .. } if *call == complete.ticket || *call == lost.ticket)));
                let before = fixture.feeds();
                let target_before = before.iter().find(|feed| feed.id == target.id()).unwrap();
                let base = (target_before.reduced, target_before.disposed);
                let counts = fixture.s1_counts(target.id());
                let roles = fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .ledger()
                    .roles_for_test();
                assert_eq!(roles[..4], [0, 0, 0, 2]);
                // The same-shaped originals of a different producer allocation
                // cannot authorize either loss disposal or actual-End replay.
                let mut foreign = CanonicalFanoutScene::prior_sealed();
                let mut remaining = 1;
                let mut diagnosis =
                    crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
                {
                    let mut ports = foreign
                        .scene
                        .real
                        .scene
                        .coordinator
                        .joint_frame_ports(&foreign.scene.producers)
                        .unwrap();
                    assert_eq!(
                        frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
                        Err(RawQuantumRefusal::ForeignCapture)
                    );
                }
                assert_eq!(remaining, 1);
                assert_eq!(fixture.feeds(), before);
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
                let mut done = false;
                for _ in 0..64 {
                    let progress = fixture.deliver_one_work(frame);
                    let feed = fixture
                        .feeds()
                        .into_iter()
                        .find(|feed| feed.id == target.id())
                        .unwrap();
                    let (replayed, disposed) = (feed.reduced - base.0, feed.disposed - base.1);
                    assert_eq!(
                        replayed + disposed + feed.staged as u64,
                        2,
                        "every original is replayed, explicitly disposed, or still owned"
                    );
                    assert!(replayed <= 1 && disposed <= 1);
                    if reverse_head && disposed != 0 {
                        assert_eq!(
                            replayed, 1,
                            "B cannot discard the earlier equal-shaped A head"
                        );
                    }
                    if !reverse_head && replayed != 0 {
                        assert_eq!(disposed, 1, "A cannot skip the earlier B head");
                    }
                    let current = fixture.s1_counts(target.id());
                    assert_eq!(
                        current.0 - counts.0,
                        replayed,
                        "bounded loss is history disposal, never S1-positive replay"
                    );
                    assert!(
                        fixture
                            .scene
                            .real
                            .scene
                            .coordinator
                            .registry()
                            .keyuse_for_test()
                            .aggregates()
                            .iter()
                            .all(|(key, counters)| key.instance != target.id()
                                || counters.active == 0)
                    );
                    if feed.staged != 0 {
                        assert_ne!(progress, QuantumSealProgress::Complete);
                    } else {
                        assert_eq!((replayed, disposed), (1, 1));
                        assert_eq!(
                            current.4,
                            usize::from(!reverse_head),
                            "B's later loss must close A's earlier Init, never resurrect it"
                        );
                        assert_eq!(current.3 - counts.3, u64::from(reverse_head));
                        done = true;
                        break;
                    }
                }
                assert!(
                    done,
                    "independent span and exact-head cursors must both progress"
                );
                let feeds = fixture.feeds();
                let s1 = fixture.s1_counts(target.id());
                let evidence = fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .keyuse_for_test()
                    .evidence();
                for _ in 0..3 {
                    fixture.deliver_one_work(frame);
                }
                assert_eq!(fixture.feeds(), feeds);
                assert_eq!(fixture.s1_counts(target.id()), s1);
                assert_eq!(
                    fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .registry()
                        .keyuse_for_test()
                        .evidence(),
                    evidence,
                    "consumed loss neither invalidates nor disposes twice"
                );
                true
            },
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SiblingLossMoment {
    None,
    BeforeProofRefusal,
    AfterProofRefusal,
}
