
impl CanonicalFanoutScene {
    fn feeds(&self) -> Vec<FeedState> {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| FeedState {
                id: record.id,
                caller: record.caller,
                reduced: record.feed.reduced(),
                staged: record.feed.staged_len(),
                disposed: record.feed.history_disposed(),
                degraded: record.feed.degraded_loss(),
                fallback: record.feed.fell_back(),
            })
            .collect()
    }

    fn push_two(&mut self, name: &str, sequence: u64) {
        for pid in [std::process::id(), self._child.id()] {
            self.scene.push(pid, 0, name, sequence);
        }
    }

    /// One H0-admitted call whose journal entry keeps START
    /// without its END (the live in-flight shape: admitted, staged,
    /// but never returned). H0 genuinely admits the ordinary
    /// physical return while the journal retains START alone;
    /// completeness of H3 cannot invent END.
    fn push_admitted_without_end(&mut self, pid: u32, name: &str, sequence: u64) {
        let (begin, end) = self.scene.encoded(pid, 0, name, sequence);
        self.scene.drain.source_mut().push_record(begin.to_vec());
        self.scene
            .drain
            .source_mut()
            .push_record(end[24..392].to_vec());
    }

    /// [`Self::push_admitted_without_end`] on both feeds.
    fn push_two_without_end(&mut self, name: &str, sequence: u64) {
        for pid in [std::process::id(), self._child.id()] {
            self.push_admitted_without_end(pid, name, sequence);
        }
    }

    /// One BEGIN record with no END at all (never admitted, never
    /// claimed): the deterministic unclaimed-open shape.
    fn push_begin_only(&mut self, pid: u32, name: &str, sequence: u64) {
        let (begin, _) = self.scene.encoded(pid, 0, name, sequence);
        self.scene.drain.source_mut().push_record(begin.to_vec());
    }

    /// [`Self::push_begin_only`] on both feeds.
    fn push_two_begin_only(&mut self, name: &str, sequence: u64) {
        for pid in [std::process::id(), self._child.id()] {
            self.push_begin_only(pid, name, sequence);
        }
    }

    fn push_distinct_create(&mut self, pid: u32, sequence: u64, result: u64) {
        let (begin, _) = self.scene.encoded(pid, 0, "C_CreateObject", sequence);
        let end = crate::semantics_objects::journal::tests::end_bytes_result(
            &begin,
            p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 10,
            result,
        );
        self.scene.drain.source_mut().push_record(begin.to_vec());
        self.scene.drain.source_mut().push_record(end.to_vec());
    }

    fn audited(
        &mut self,
        physical: usize,
        admissions: usize,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) -> IngestedJointQuantum {
        let raw = self.scene.collect_with_fault(fault);
        assert_eq!(
            raw.h0_input(self.scene.real.lane.domain(), 64)
                .unwrap()
                .0
                .len(),
            physical
        );
        self.scene.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = self.scene.real.tick();
        assert_eq!(self.scene.real.h0.0.borrow().last_calls.len(), physical);
        let coordinator = &mut self.scene.real.scene.coordinator;
        coordinator.stage_semantic_batch(batch);
        coordinator
            .prepare_staged_semantic_batch(&mut self.scene.real.lane, None)
            .unwrap();
        assert_eq!(
            coordinator
                .prepared_semantic_batch()
                .unwrap()
                .admissions()
                .count(),
            admissions
        );
        let raw = self.scene.real.h0.0.borrow_mut().collected.take().unwrap();
        let ingested = raw
            .ingest(
                coordinator.joint_capture_mut().adapter_mut(),
                &self.scene.producers,
                &self.grant,
            )
            .unwrap_or_else(|(_, reason)| panic!("same original ingestion: {reason:?}"));
        assert_eq!(
            claim_and_finish(&mut self.scene, &ingested).len(),
            admissions
        );
        // Existing commit applies actual staged payloads to the selected feeds.
        // Atomic publication/revision wiring is explicitly the later Task5 gate.
        self.scene
            .real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut self.scene.real.lane))
            .unwrap();
        acquire(&mut self.scene, ingested, &self.attached, fault)
    }
}

#[test]
fn joint_one_audit_fans_out_two_domains() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let mut frame = fixture.audited(2, 2, &BirthFault);
    let identity = frame.identity();
    let frontier = frame.frontier();
    assert_eq!(
        fixture
            .feeds()
            .iter()
            .map(|feed| (feed.reduced, feed.staged))
            .collect::<Vec<_>>(),
        [(1, 1), (1, 1)]
    );
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    for target in &targets {
        assert!(
            fixture
                .births
                .iter()
                .any(|(caller, witness, _)| *caller == target.caller()
                    && witness.receipt().domain() == target.bootstrap().domain())
        );
    }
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
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.bind_targets(&ports),
            Err(RawQuantumRefusal::DispositionMismatch)
        );
        for index in 0..2 {
            assert_eq!(
                frame.seal_next(&mut ports, &mut births, &BirthFault),
                Ok(QuantumSealProgress::DeliveryReady)
            );
            assert_eq!(births.seen.len(), index + 1);
            assert_eq!(
                frame.seal_next(&mut ports, &mut births, &BirthFault),
                Ok(QuantumSealProgress::DeliveryReady)
            );
            assert_eq!(
                births.seen.len(),
                index + 1,
                "retry never seals or reads birth twice"
            );
            assert_eq!(
                frame.deliver_next(&mut ports),
                Ok(if index == 0 {
                    QuantumSealProgress::LocalPending
                } else {
                    QuantumSealProgress::Complete
                })
            );
        }
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, &BirthFault),
            Ok(QuantumSealProgress::Complete)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete)
        );
        let disposed = frame
            .finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("all consumers disposed: {reason:?}"));
        assert!(disposed.identity() == identity);
        assert_eq!(disposed.frontier(), frontier);
    }
    assert_ne!(
        births.seen[0].2, births.seen[1].2,
        "different original images/bindings"
    );
    assert_eq!(
        births.seen.iter().map(|seen| seen.0).collect::<Vec<_>>(),
        targets.iter().map(JointFeedTarget::id).collect::<Vec<_>>()
    );
    drop(births);
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.reduced == 2 && feed.staged == 0 && !feed.degraded && !feed.fallback)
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
    fixture.scene.assert_claims(&[]);
}

#[test]
fn joint_two_feeds_share_nonzero_audited_fallback_once() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let mut frame = fixture.audited(2, 2, &BirthFault);
    assert!(matches!(
        frame.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 4,
            pending_floor: None
        }
    ));
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: true,
    };
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        for index in 0..2 {
            assert_eq!(
                frame.seal_next(&mut ports, &mut births, &BirthFault),
                Ok(QuantumSealProgress::DeliveryReady)
            );
            assert_eq!(
                frame.deliver_next(&mut ports),
                Ok(if index == 0 {
                    QuantumSealProgress::LocalPending
                } else {
                    QuantumSealProgress::Complete
                })
            );
        }
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete)
        );
        frame
            .finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("audited fallback disposed both: {reason:?}"));
    }
    assert_eq!(births.seen.len(), 2);
    assert_ne!(
        births.seen[0].2, births.seen[1].2,
        "first refusal does not choose the next witness by guessed ordinal"
    );
    drop(births);
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.reduced == 2 && feed.staged == 0 && feed.fallback && !feed.degraded)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (2, false),
        "both feeds borrow the same nonzero taken H3, no genesis second take"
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
        [0, 0, 0, 0],
        "completed originals release Raw/H8/Model/H9 after once-only fallback; legitimate live S1 associations keep their own roles"
    );
}

/// Running-path bounds twin: the same audited fallback as above, but
/// with the delivery window posed below every staged admission after
/// the seal. The staged claims fall out of frame, so the running
/// wrapper refuses; forcing the bounds check true replays instead.
#[test]
fn joint_running_fallback_refuses_out_of_window_staged_claim() {
    for posed in [false, true] {
        let mut fixture = CanonicalFanoutScene::prior_sealed();
        fixture.push_two("C_SignInit", 2);
        let mut frame = fixture.audited(2, 2, &BirthFault);
        assert!(
            matches!(
                frame.audit_for_test().h3_for_test(),
                H3DispositionEvidence::Clean {
                    staged_max: 4,
                    pending_floor: None
                }
            ),
            "control: the real window covers the staged admissions",
        );
        let h0 = fixture.scene.real.h0.clone();
        let mut births = NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: true,
        };
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, &BirthFault),
            Ok(QuantumSealProgress::DeliveryReady),
            "posed={posed}: the seal runs before the window pose",
        );
        if posed {
            frame.pose_delivery_window_for_test(0, 0);
        }
        assert_eq!(
            frame.deliver_next(&mut ports),
            if posed {
                Err(RawQuantumRefusal::DispositionMismatch)
            } else {
                Ok(QuantumSealProgress::LocalPending)
            },
            "posed={posed}: out-of-window staged claims refuse on the running path",
        );
    }
}

#[test]
fn joint_fallback_preflight_preserves_incomplete_admitted_original() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let first = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .next()
        .unwrap();
    let pid = fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .get(first.caller())
        .unwrap()
        .pin()
        .pid();
    let (begin, end) = fixture.scene.encoded(pid, 0, "C_SignInit", 2);
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    // H0 genuinely admits the ordinary physical return, while the journal
    // retains START without its END. Completeness of H3 cannot invent END.
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(end[24..392].to_vec());
    let mut frame = fixture.audited(1, 1, &BirthFault);
    let before = fixture.feeds();
    let owner = fixture.scene.real.scene.coordinator.joint_capture();
    let claims = owner.adapter().invocation_claims_for_test();
    let starts = owner.adapter().retained_starts_for_test();
    let roles = owner.ledger().roles_for_test();
    assert_eq!(claims.0, 1);
    assert_eq!(roles[..4], [0, 1, 0, 1]);
    assert_eq!(
        owner
            .adapter()
            .retained_start_bytes_for_test((u64::from(pid), 2)),
        Some(begin)
    );
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: true,
    };
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, &BirthFault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Err(RawQuantumRefusal::DispositionMismatch),
            "completed-original preflight precedes any H9 fallback mutation"
        );
    }
    drop(births);
    assert_eq!(fixture.feeds(), before);
    let owner = fixture.scene.real.scene.coordinator.joint_capture();
    assert_eq!(owner.adapter().invocation_claims_for_test(), claims);
    assert_eq!(owner.adapter().retained_starts_for_test(), starts);
    assert_eq!(owner.ledger().roles_for_test(), roles);
    assert_eq!(
        owner
            .adapter()
            .retained_start_bytes_for_test((u64::from(pid), 2)),
        Some(begin)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (2, false),
        "refusal neither retakes H3 nor acknowledges a loss"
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

struct NoFrameBirths;
impl JointBirthEvidenceSource for NoFrameBirths {
    fn take_for(
        &mut self,
        _: &JointFeedTarget,
        _: &SemanticCallerBinding,
 _cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
        panic!("collection-wide loss must fan out before any fresh per-domain birth");
    }
    fn read_pass_over(&self) -> bool {
        false
    }
}

#[test]
fn joint_original_loss_fans_out_before_ack() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let original = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project()
        .objects;
    fixture.push_two("C_SignInit", 2);
    // Genuine H0 no-file refusal: ordinary bytes from the native END recipe,
    // with its actual descriptor removed only at the injected H0 I/O leaf.
    // Nobody can say which process made the call, so every history has the
    // hole. H3 itself must produce the loss barrier; no scripted
    // disposition/cut.
    let (_, ordinary) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_SignFinal", 3);
    let mut ordinary = ordinary[24..392].to_vec();
    let of_process = std::mem::offset_of!(p11scope_ebpf_common::Event, image.task_cookie);
    ordinary[of_process..of_process + 8].fill(0);
    let slot = fixture.scene.real.h0.0.borrow().io.slot(0, "C_SignFinal");
    fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .io
        .endpoints
        .retain(|(index, _, _)| *index != slot);
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(ordinary);
    let mut frame = fixture.audited(3, 2, &BirthFault);
    let failure = frame
        .failure_for_test()
        .expect("actual finalizer loss is adjudicated once");
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::H3Loss
    );
    let voided = failure
        .h3_voided
        .expect("the original H3 barrier needs acknowledgement");
    for object in &original {
        assert!(failure.effects.effects.iter().any(|effect| matches!(effect, ObjectEffect::Retired { object: id, reason: ObjectGap::OutcomeLost } if *id == object.id)));
    }
    let effects = failure.effects.clone();
    let receipts = fixture.receipts();
    {
        let a = frame
            .audited_failure_for_test(receipts[0].domain())
            .unwrap();
        let b = frame
            .audited_failure_for_test(receipts[1].domain())
            .unwrap();
        assert!(
            std::ptr::eq(a.failure(), b.failure()),
            "both domains borrow the original failure, never recomputed scope/effects"
        );
        assert!(std::ptr::eq(a.h3(), b.h3()), "same original audit H3");
        assert!(a.identity() == frame.identity());
        assert_eq!(a.frontier(), frame.frontier());
    }
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut NoFrameBirths, &BirthFault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::LocalPending)
        );
        frame = match frame.finish_frame(&mut ports) {
            Err((original, reason)) => {
                assert_eq!(reason, RawQuantumRefusal::DispositionMismatch);
                original
            }
            Ok(_) => panic!("one consumer cannot acknowledge a collection-wide void"),
        };
    }
    assert_eq!(
        fixture.feeds().iter().filter(|feed| feed.degraded).count(),
        1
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
    assert_eq!(frame.failure_for_test().unwrap().effects, effects);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut NoFrameBirths, &BirthFault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete)
        );
    }
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0,
        "delivery is not acknowledgement"
    );
    assert!(fixture.feeds().iter().all(|feed| feed.degraded
        && !feed.fallback
        && feed.reduced == 1
        && feed.staged == 0
        && feed.disposed == 1));
    // Fail-visible: every caller whose Joint feed this loss ended names
    // the seal failure (staged for the next publication), so
    // `authority_lost` never stands without a cause. The gap carries
    // its caller: a caller-less or misattributed gap fails here.
    let mut degraded: Vec<_> = fixture
        .feeds()
        .iter()
        .map(|feed| Some(feed.caller))
        .collect();
    degraded.sort();
    let mut named: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| {
            gap.subject == "Joint key operations unavailable; retained S1"
                && gap.reason == "joint_seal_h3_loss_history_loss"
        })
        .map(|gap| gap.caller)
        .collect();
    named.sort();
    assert_eq!(degraded.len(), 2, "both Joint feeds ended");
    assert_eq!(
        named, degraded,
        "each ended Joint feed names its seal loss under its own caller"
    );
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame
            .finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| {
                panic!("both original loss deliveries complete: {reason:?}")
            });
    }
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        voided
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
}
