fn mixed_image_and_exact_refusal_pending(scenario: MixedRefusalControl) {
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::{EndpointClass, JournalGap, endpoint_class};
    let pending = scenario != MixedRefusalControl::ImageOnly;
    let resource_refused = scenario == MixedRefusalControl::ResourcePending;

    let mut scene = MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &[
            "C_CreateObject",
            "C_SignInit",
            "C_SignUpdate",
            "C_SignFinal",
            "C_GetSessionInfo",
            "C_EncapsulateKey",
            // Packet 6.07c: the still-negative control (appended so
            // existing slots never shift).
            "C_WrapKeyAuthenticated",
        ],
        true,
    );
    let c_pid = std::process::id();
    let child_b = OwnedStoppedChild::new();
    let child_a = OwnedStoppedChild::new();
    add_initial_machine_image(
        &mut scene,
        child_b.id(),
        ImageIdentity {
            task_cookie: 72,
            exec_id: 0,
        },
    );
    add_initial_machine_image(
        &mut scene,
        child_a.id(),
        ImageIdentity {
            task_cookie: 74,
            exec_id: 0,
        },
    );
    for (pid, sequence) in [(c_pid, 1), (c_pid, 2), (child_b.id(), 1), (child_b.id(), 2)] {
        scene.scene.push(pid, 0, "C_SignInit", sequence);
    }
    push_bare_call_on(&mut scene, child_a.id(), 0, "C_GetSessionInfo", 1);
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Births"]);
    let prepared = scene
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let a_input = prepared
        .admissions()
        .find(|input| input.journal_binding().1.task_cookie == 74)
        .unwrap()
        .clone();
    let a_proof = prepared
        .claims()
        .find(|(at, _)| *at == a_input.h0_ordinal())
        .unwrap()
        .1
        .as_ref()
        .copied()
        .expect("the irrelevant A original binds its actual retained key");
    scene.published_labeled("mixed-scope-original-births", None);
    assert!(matches!(
        scene.poll_commit(0).unwrap(),
        JointCommitProgress::Published(_)
    ));
    let coordinator = &scene.scene.real.scene.coordinator;
    let targets = coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let c = targets
        .iter()
        .copied()
        .find(|target| {
            coordinator
                .semantic_bindings()
                .get(target.caller())
                .unwrap()
                .image()
                .task_cookie
                == 71
        })
        .unwrap();
    let b = targets
        .iter()
        .copied()
        .find(|target| target.id() != c.id())
        .unwrap();
    let c_proof = c.bootstrap().proof();
    assert_ne!(a_proof, c_proof);

    for (pid, sequence) in [(c_pid, 3), (c_pid, 4), (child_b.id(), 3), (child_b.id(), 4)] {
        scene.scene.push(pid, 0, "C_SignInit", sequence);
    }
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Births"]);
    let prepared = scene
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let c_input = prepared
        .admissions()
        .find(|input| c_proof.matches_admitted(input))
        .unwrap()
        .clone();
    let (row, control, _) = scene.native.publisher.publish_stamped(
        &["0", "0", "0", "0", "1"],
        scene.scene.attached.as_ref().unwrap().generation(),
    );
    assert!(
        scene
            .native
            .rows
            .insert(
                c.bootstrap().domain(),
                vec![NativeBirthRows { row, control }]
            )
            .is_some()
    );
    let replay_resource = scenario == MixedRefusalControl::ReplayResource;
    let disposed_before = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.id == c.id())
        .unwrap()
        .feed
        .history_disposed();
    if replay_resource {
        scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .inject_replay_resource_failure_for_test();
    }
    scene.published_labeled("mixed-scope-native-c-refusal", None);
    let disposed_by_close = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.id == c.id())
        .unwrap()
        .feed
        .history_disposed()
        - disposed_before;
    assert_eq!(
        disposed_by_close,
        if replay_resource {
            FALLBACK_CLOSE_UNITS
        } else {
            0
        },
        "the resource failure disposes both of C's heads (control: none otherwise)"
    );
    assert!(matches!(
        scene.poll_commit(0).unwrap(),
        JointCommitProgress::Published(_)
    ));
    let coordinator = &mut scene.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.registry().feed_mode_for_test(c.id()),
        Some(FeedMode::S1Only)
    );
    assert_eq!(
        coordinator.registry().feed_mode_for_test(b.id()),
        Some(FeedMode::Joint)
    );
    assert_eq!(
        coordinator
            .joint_capture_mut()
            .adapter_mut()
            .bind_admitted_key(&c_input),
        Ok(c_proof),
        "C retains its original key-era without an image taint"
    );
    assert_eq!(
        coordinator
            .joint_capture_mut()
            .adapter_mut()
            .bind_admitted_key(&a_input),
        Ok(a_proof)
    );

    let child_e = OwnedStoppedChild::new();
    let e_image = ImageIdentity {
        task_cookie: 75,
        exec_id: 0,
    };
    scene.scene.real.bind(child_e.id(), e_image, 0);
    if resource_refused {
        let (begin_a, _) = scene.scene.encoded(child_a.id(), 0, "C_SignInit", 2);
        scene.scene.drain.source_mut().push_record(begin_a.to_vec());
        scene.scene.drain.source_mut().push_record(begin_a.to_vec());
    } else {
        // KEM used to be the still-negative control here; it is
        // modeled now, so the still-negative authenticated wrap
        // carries the control.
        assert_eq!(
            endpoint_class(function_id("C_WrapKeyAuthenticated")),
            Some(EndpointClass::NegativeOnlyAffecting)
        );
        assert_ne!(
            crate::kinds::descriptor("C_WrapKeyAuthenticated").unwrap(),
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        let (mut begin_a, _) = scene
            .scene
            .encoded(child_a.id(), 0, "C_WrapKeyAuthenticated", 2);
        begin_a[5] = p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
        assert!(
            p11scope_ebpf_common::object_journal::validate_begin(&begin_a, None)
                .unwrap()
                .no_end()
        );
        scene.scene.drain.source_mut().push_record(begin_a.to_vec());
    }
    scene.scene.push(child_b.id(), 0, "C_SignInit", 5);
    scene.scene.push(c_pid, 0, "C_SignInit", 5);
    if pending {
        scene.scene.push(child_e.id(), 0, "C_SignInit", 1);
    }
    let mut raw = scene.scene.collect_with_fault(&BirthFault);
    let first = {
        let mut held = scene.scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *held;
        io.script.fail_cookie = pending.then_some(e_image.task_cookie);
        let first = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(first.calls().count(), 2);
        assert_eq!(first.awaiting_floor(), pending.then_some(12));
        first
    };
    if pending {
        let mut held = scene.scene.real.h0.0.borrow_mut();
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *held;
        io.script.fail_cookie = None;
        let mut completed = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(completed.calls().count(), 1);
        assert_eq!(completed.calls().next().unwrap().position(), Some(12));
        assert_eq!(completed.allocated_below(), 13);
        assert_eq!(stash_refresh_report(stash, &mut completed).1, 0);
        assert_eq!(stash.min_outcome_position(), Some(12));
    }
    let coordinator = &mut scene.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(
        SemanticBatch::from_tick_report(
            scene.scene.real.lane.domain(),
            first,
            Vec::new(),
            now_ns(),
        )
        .unwrap(),
    );
    coordinator
        .prepare_staged_semantic_batch(&mut scene.scene.real.lane, None)
        .unwrap();
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &scene.scene.producers,
            scene.machine.retained_drain_grant_for_test().unwrap(),
        )
        .unwrap_or_else(|(_, reason)| panic!("original mixed-scope raw: {reason:?}"));
    let mut claims = Vec::new();
    while let Some(claim) = coordinator
        .claim_next_prepared_admission(&scene.scene.producers, &ingested)
        .unwrap()
    {
        claims.push(claim);
    }
    assert_eq!(claims.len(), 2);
    assert_eq!(claims[0], (10, Ok(b.bootstrap().proof())));
    let exact = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .find(|input| input.h0_ordinal() == 11)
        .unwrap();
    assert!(c_proof.matches_admitted(exact));
    assert!(coordinator.registry().admitted_feed_is_s1only(exact));
    while coordinator
        .stage_next_prepared_admission_with_disposition(&scene.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&scene.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.scene.real.lane))
        .unwrap();
    let attached = scene.scene.attached.as_ref().unwrap();
    let mut frame = coordinator
        .audit_ingested_quantum(ingested, &scene.scene.producers, attached, &BirthFault)
        .unwrap_or_else(|(_, reason)| panic!("original mixed-scope audit: {reason:?}"));
    assert_eq!(
        frame.audit_for_test().resource_refused_for_test(),
        resource_refused,
        "valid negative-only NO_END taints A without a resource-custody contradiction"
    );
    let failures = frame.original_failures_for_test().collect::<Vec<_>>();
    assert_eq!(
        failures
            .iter()
            .map(|failure| failure.gap)
            .collect::<Vec<_>>(),
        if pending {
            vec![JournalGap::ImageTainted, JournalGap::H3Pending]
        } else {
            vec![JournalGap::ImageTainted]
        }
    );
    assert!(failures[0].affects_proof_for_test(&a_proof));
    assert!(failures[0].affects_proof_for_test(&c_proof));
    assert!(!failures[0].affects_domain(b.bootstrap().domain()));
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(c_proof)
    );
    // The native refusal's fallback close destroyed C's proof and
    // fenced its key there (ruling R10), so once the exact refusal
    // kills that key its binding mints the successor at once.
    let successor = coordinator
        .joint_capture_mut()
        .adapter_mut()
        .bind_admitted_key(&c_input)
        .expect("the exact refused C image is still untainted");
    assert!(
        successor.reseed_supersedes(&c_proof),
        "the refused C key binds its fenced successor, never the dead key"
    );
    // The close discloses its typed decision as exactly one registry
    // gap on C's caller (the delivery arm's only production write of
    // the fallback-fence disclosure): reason rebuilt from the typed
    // fence the adapter recorded, never parsed back from text.
    let fenced = coordinator
        .joint_capture()
        .adapter()
        .fallback_fence_for_test(&c_proof)
        .expect("the proof-destroying close fenced C's key");
    let decision = crate::semantics_objects::journal::FallbackFenceDecision {
        fence: fenced.fence,
        chain: 0,
        backoff_passes: 0,
        successor_allowed: true,
        straddlers: 0,
        straddlers_at_least: false,
    };
    assert_eq!(
        (fenced.chain, fenced.wait),
        (0, 0),
        "C sealed before its close: no unproductive chain"
    );
    let registry = coordinator.registry();
    // Applied gaps carry their repeat count (an identical second write
    // bumps it instead of adding a row); staged ones count once each.
    let disclosed = registry
        .gaps()
        .iter()
        .cloned()
        .zip(registry.gap_repeats().iter().copied())
        .chain(
            registry
                .staged_gaps_for_test()
                .into_iter()
                .map(|gap| (gap, 1)),
        )
        .filter(|(gap, _)| {
            gap.subject == crate::semantics_objects::journal::joint_audit::FALLBACK_FENCED_SUBJECT
        })
        .map(|(gap, repeats)| {
            (
                gap.caller, gap.module, gap.pid, gap.reason, gap.budget, repeats,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        disclosed,
        vec![(
            Some(c.caller()),
            None,
            None,
            decision.gap_reason(FALLBACK_CLOSE_UNITS),
            None,
            1
        )],
        "one fallback-fence gap, written once, exactly the typed decision"
    );
    let work =
        failures[0].effects.effects.len() + coordinator.registry().joint_history_targets().count();
    if scenario == MixedRefusalControl::Provenance {
        frame.assert_pending_refusal_provenance_for_test(
            coordinator.joint_capture_mut().adapter_mut(),
            c_proof,
            a_proof,
            b.bootstrap().proof(),
        );
    }
    if !pending {
        let attached = scene.scene.attached.take().unwrap();
        let mut rows = scene
            .native
            .rows
            .remove(&b.bootstrap().domain())
            .unwrap()
            .into_iter()
            .map(|row| (b.bootstrap().domain(), row))
            .collect::<Vec<_>>();
        finish_reserved_birth_frame(
            &mut scene.scene,
            &attached,
            scene.machine.retained_births_for_test(),
            &mut rows,
            frame,
        );
        let coordinator = &scene.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().joint_feeds(), 1);
        assert_eq!(
            coordinator.registry().feed_mode_for_test(b.id()),
            Some(FeedMode::Joint)
        );
        for target in [b, c] {
            assert_eq!(
                coordinator
                    .registry()
                    .instance_semantic_edges()
                    .find(|record| record.id == target.id())
                    .unwrap()
                    .api_returns,
                Some(5)
            );
        }
        assert_live_sign_associations(coordinator.registry(), &[b.id(), c.id()]);
        assert_eq!(
            coordinator.joint_capture().ledger().roles_for_test(),
            [0, 0, 0, 0, 2],
            "only the exact B/C live operations retain association custody"
        );
        scene.scene.assert_claims(&[]);
        let before = coordinator
            .registry()
            .instance_semantic_edges()
            .filter(|record| [b.id(), c.id()].contains(&record.id))
            .map(|record| {
                (
                    record.id,
                    (
                        record.semantics.as_ref().unwrap().completed(),
                        record.api_returns.unwrap(),
                    ),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        scene.scene.push(child_b.id(), 0, "C_SignFinal", 6);
        scene.scene.push(c_pid, 0, "C_SignFinal", 6);
        let ingested = prepare_disposing_s1_batch(
            &mut scene.scene,
            2,
            scene.machine.retained_drain_grant_for_test().unwrap(),
        );
        let terminal = acquire(&mut scene.scene, ingested, &attached, &BirthFault);
        finish_reserved_birth_frame(
            &mut scene.scene,
            &attached,
            scene.machine.retained_births_for_test(),
            &mut rows,
            terminal,
        );
        let coordinator = &scene.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().joint_feeds(), 1);
        assert_eq!(
            coordinator.registry().feed_mode_for_test(b.id()),
            Some(FeedMode::Joint)
        );
        assert!(coordinator.registry().keyuse_for_test().open().is_empty());
        assert_eq!(
            coordinator.joint_capture().ledger().roles_for_test(),
            [0; 5]
        );
        for record in coordinator.registry().instance_semantic_edges() {
            if let Some((completed, physical)) = before.get(&record.id) {
                assert_eq!(record.api_returns, Some(physical + 1));
                assert_eq!(
                    record.semantics.as_ref().unwrap().completed(),
                    completed + 1
                );
                assert!(
                    record
                        .semantics
                        .as_ref()
                        .unwrap()
                        .active_summary()
                        .is_empty()
                );
            }
        }
        scene.scene.assert_claims(&[]);
        return;
    }
    let mut ports = coordinator
        .joint_frame_ports(&scene.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    for _ in 0..work {
        if frame.negative_effects_complete_for_test(c.bootstrap().domain()) == Some(true) {
            break;
        }
        let mut remaining = 1;
        let mut diagnosis =
            crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
        frame
            .deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis)
            .unwrap();
    }
    assert_eq!(
        frame.negative_effects_complete_for_test(c.bootstrap().domain()),
        Some(true)
    );
    if resource_refused {
        use crate::semantics_key_use::{SealFailureDisposition, disposition_of};
        assert_eq!(
            disposition_of(
                frame
                    .original_failures_for_test()
                    .find(|failure| failure.gap == JournalGap::H3Pending)
                    .unwrap()
                    .gap
            ),
            SealFailureDisposition::Retry
        );
        assert!(
            frame
                .original_failures_for_test()
                .all(|failure| failure.gap != JournalGap::ResourceUnavailable)
        );
        assert_eq!(
            frame
                .audited_failure_for_test(c.bootstrap().domain())
                .unwrap()
                .disposition(),
            SealFailureDisposition::Fallback,
            "the resource flag cannot manufacture an absent ResourceUnavailable original"
        );
        let before = (
            ports.read().1.adapter().invocation_claims_for_test(),
            ports.read().1.ledger().roles_for_test(),
        );
        for _ in 0..2 {
            assert_eq!(
                frame.defer_pending_h3(&mut ports, &scene.scene.real.lane),
                Ok(QuantumSealProgress::LocalPending)
            );
        }
        let (_, refusal) = frame
            .finish_pending_h3(&mut ports, &scene.scene.real.lane)
            .err()
            .expect("incomplete resource custody must remain local");
        assert_eq!(refusal, RawQuantumRefusal::H3Undisposed);
        assert_eq!(
            (
                ports.read().1.adapter().invocation_claims_for_test(),
                ports.read().1.ledger().roles_for_test(),
            ),
            before
        );
        return;
    }
    assert_eq!(
        frame.defer_pending_h3(&mut ports, &scene.scene.real.lane),
        Ok(QuantumSealProgress::AwaitFutureInput),
        "the mixed union preserves exact-key negative delivery and original pending custody"
    );
    frame
        .finish_pending_h3(&mut ports, &scene.scene.real.lane)
        .unwrap_or_else(|(_, reason)| panic!("original mixed pending finish: {reason:?}"));
}

/// Scripts the loss counters over a faithful H0: every other seam
/// delegates to the scene's shared H0 unchanged. An empty script reads
/// as no counter, like the seam's default. The machine polls the three
/// counters independently, and `polls` counts each one's lookups (ring,
/// stash insert, stash mismatch) for the budget cells.
struct PublishLossStub<I> {
    inner: I,
    ring_loss: std::collections::VecDeque<u64>,
    stash_insert_loss: std::collections::VecDeque<u64>,
    stash_mismatch_loss: std::collections::VecDeque<u64>,
    polls: std::rc::Rc<[std::cell::Cell<usize>; 3]>,
}

impl<I: crate::inventory_semantics::LaneTestIo> crate::inventory_semantics::LaneTestIo
    for PublishLossStub<I>
{
    fn events_ring_loss(&mut self) -> Option<u64> {
        self.polls[0].set(self.polls[0].get() + 1);
        self.ring_loss.pop_front()
    }

    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        self.polls[1].set(self.polls[1].get() + 1);
        self.stash_insert_loss.pop_front()
    }

    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        self.polls[2].set(self.polls[2].get() + 1);
        self.stash_mismatch_loss.pop_front()
    }

    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        self.inner.coverage_failure_cause()
    }

    fn stash_pending_floor(&self) -> Option<u64> {
        self.inner.stash_pending_floor()
    }

    fn inspect_pending_h3(
        &self,
        inspect: &mut dyn FnMut(
            &crate::semantic_capture::SemanticCapture,
            &crate::inventory_semantics::RefreshReceiptStash,
            &crate::attach::SessionDrainProducers,
        ),
    ) {
        self.inner.inspect_pending_h3(inspect)
    }

    fn semantic_published(&mut self) {
        self.inner.semantic_published()
    }

    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        self.inner.begin_terminal_cleanup()
    }

    fn finish_terminal_cleanup(
        &mut self,
        second_signal: &dyn Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        self.inner.finish_terminal_cleanup(second_signal, out)
    }

    fn poll_terminal_detach(
        &mut self,
        out: &mut dyn std::io::Write,
    ) -> anyhow::Result<crate::attach::ProducerDetachProgress> {
        self.inner.poll_terminal_detach(out)
    }

    fn tick_targets(&mut self, pins: &[std::sync::Arc<crate::process::PidPin>]) {
        self.inner.tick_targets(pins)
    }

    fn service_live_discovery(&mut self) {
        self.inner.service_live_discovery()
    }

    fn collection_saturated(&self) -> bool {
        self.inner.collection_saturated()
    }

    fn retained_registration_ns(&self, image: p11scope_ebpf_common::ImageIdentity) -> Option<u64> {
        self.inner.retained_registration_ns(image)
    }

    fn validate_attachment(
        &mut self,
        subset: &crate::inventory_semantics::AttestedSubset,
        judged: crate::attach::JudgedFiles,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.inner.validate_attachment(subset, judged)
    }

    fn take_refresh_receipt(
        &mut self,
        pin: &std::sync::Arc<crate::process::PidPin>,
        slot: u32,
    ) -> Option<crate::semantic_capture::CurrentPartitionReceipt> {
        self.inner.take_refresh_receipt(pin, slot)
    }

    fn stash_admission_evidence(
        &mut self,
        receipts: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
        outcomes: Vec<crate::semantic_capture::TickOutcome>,
    ) {
        self.inner.stash_admission_evidence(receipts, outcomes)
    }

    fn physical_gaps(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.inner.physical_gaps(domain, gaps)
    }

    fn validate_collected_preparation(
        &self,
        raw: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.inner.validate_collected_preparation(raw)
    }

    fn physical_gaps_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.inner.physical_gaps_collected(domain, gaps, raw)
    }

    fn begin_read_pass(&self) {
        self.inner.begin_read_pass();
    }

    fn receipt_pass_over(&self) -> bool {
        self.inner.receipt_pass_over()
    }

    fn validate_current(
        &mut self,
        receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        self.inner.validate_current(receipt, report)
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner.tick(domain)
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner.refresh(pin, slot)
    }

    fn refresh_collected(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        slot: u32,
        raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &crate::semantics_objects::journal::JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.inner
            .refresh_collected(pin, slot, raw, adapter, producers)
    }

    fn has_pending_evidence(&self) -> bool {
        self.inner.has_pending_evidence()
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        self.inner.finish(domain)
    }

    fn quiescent(&mut self) -> bool {
        self.inner.quiescent()
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.inner.positions()
    }

    fn drain_events_to(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        self.inner.drain_events_to(stop, quantum)
    }

    fn drain_discovery_to(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        self.inner.drain_discovery_to(stop, quantum)
    }
}
