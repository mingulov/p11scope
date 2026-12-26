
/// The real binder must not spend New before the same collected H0 can carry
/// its birth. Only the native I/O is substituted; no semantic binding exists
/// before this production refresh/admission path runs.
#[test]
fn joint_real_bind_refresh_preserves_collected_first_new() {
    for (tick_first, refuse_first) in [(true, false), (true, true), (false, false), (false, true)] {
        let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
        let mut scene = JointScene::from_held(held, Some(attached));
        // Bind a genuinely different ledger to this same actual producer
        // allocation while its cursor is still initial. It cannot refresh a
        // later raw collected through the canonical owner.
        let mut foreign_adapter =
            JournalAdapter::new(crate::semantics_objects::journal::JournalLimits::policy());
        let reserve = scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        let foreign_raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut scene.drain,
            &publish_object_descriptors(),
            64,
            None,
            &BirthFault,
            &scene.producers,
            |bytes| reserve.reserve(bytes),
            &mut foreign_adapter,
        )
        .unwrap();
        drop(foreign_raw);
        let pid = std::process::id();
        let image = ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        SIGHT_NS.with(|clock| clock.set(1_005));
        scene.real.h0.0.borrow_mut().io.script.local = 1;
        let caller = scene.real.scene.admit(pid, 50);
        let (module, path) = &scene.real.modules[0];
        scene.real.scene.coordinator.registry_mut().note_mapping(
            caller,
            pid,
            ModuleInfo {
                path: path.clone(),
                key: module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("held-provider".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(2),
                admission_reasons: Vec::new(),
            },
            60,
        );
        scene.real.scene.coordinator.commit_batch(false).unwrap();
        let candidate = scene
            .real
            .scene
            .coordinator
            .prepare_legacy_semantic_candidate(caller, scene.real.lane.domain())
            .expect("the actual Detailed caller retains its first custody allocation");
        let original_pin = candidate.pin();
        drop(candidate);
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .io
            .targets
            .insert(pid, (original_pin.clone(), image));
        assert_eq!(scene.real.scene.coordinator.semantic_bindings().len(), 0);
        scene.push(pid, 0, "C_CreateObject", 1);
        let raw = scene.collect_with_fault(&BirthFault);
        let original_quantum = raw.h0_identity();
        assert_eq!(raw.pending_h0_records(), 1);
        let original_boundary = scene.drain.consumption_cut().unwrap();
        scene.real.h0.0.borrow_mut().collected = Some(raw);
        let early_batch = tick_first.then(|| scene.real.tick());
        let retained_records = scene
            .real
            .h0
            .0
            .borrow()
            .collected
            .as_ref()
            .unwrap()
            .pending_h0_records();
        let roles = scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test();
        let hold = refuse_first.then(|| {
            let registry = scene.real.scene.coordinator.registry();
            let snapshot = registry.semantic_resource_snapshot();
            registry
                .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
                .unwrap()
        });
        let mut raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
        assert_eq!(
            raw.validate_refresh(&foreign_adapter, &scene.producers),
            Err(RawQuantumRefusal::ForeignLedger),
            "equal producer allocation cannot replace the original ledger"
        );
        let foreign_producers = crate::attach::SessionDrainProducers::test_pair(
            scene.real.lane.domain(),
            EventsDomain::test_standin(scene.producers.events_id()),
        );
        assert_eq!(
            crate::inventory::bind_semantic_callers_for_test(
                &mut scene.real.scene.coordinator,
                &mut scene.real.lane,
                &mut raw,
                &foreign_producers,
            ),
            Err(RawQuantumRefusal::ForeignCapture),
            "equal native/map IDs cannot start a foreign refresh"
        );
        assert!(scene.real.h0.0.borrow().last_refresh_observation.is_none());
        assert_eq!(scene.real.scene.coordinator.semantic_bindings().len(), 0);
        crate::inventory::bind_semantic_callers_for_test(
            &mut scene.real.scene.coordinator,
            &mut scene.real.lane,
            &mut raw,
            &scene.producers,
        )
        .expect("the binder borrows the same original collected prefix");
        {
            let mut owned = scene.real.h0.0.borrow_mut();
            let slot = owned.io.slot(0, "C_SignInit");
            let before = (
                owned.io.script.now,
                owned.io.script.health.len(),
                owned.io.script.raises,
                owned.capture.positions.next_token,
                raw.pending_h0_records(),
            );
            let mut foreign_capture =
                SemanticCapture::in_domain(scene.real.lane.domain(), TickLimits::default())
                    .unwrap();
            assert!(
                foreign_capture
                    .refresh_collected_with(
                        &mut owned.io,
                        original_pin.clone(),
                        slot,
                        &mut raw,
                        scene.real.scene.coordinator.joint_capture().adapter(),
                        &scene.producers,
                    )
                    .is_err()
            );
            assert_eq!(
                (
                    owned.io.script.now,
                    owned.io.script.health.len(),
                    owned.io.script.raises,
                    owned.capture.positions.next_token,
                    raw.pending_h0_records(),
                ),
                before,
                "another Capture in the same native domain refuses before any audit or scan"
            );
        }
        scene.real.h0.0.borrow_mut().collected = Some(raw);
        {
            let owned = scene.real.h0.0.borrow();
            assert_eq!(
                owned.last_refresh_observation,
                Some(if tick_first {
                    ObserveOutcome::Continued
                } else {
                    ObserveOutcome::New
                }),
                "real refresh observation: tick_first={tick_first}, refuse_first={refuse_first}"
            );
            let raw = owned.collected.as_ref().unwrap();
            assert!(raw.h0_identity() == original_quantum);
            assert_eq!(raw.pending_h0_records(), retained_records);
        }
        assert_eq!(
            scene.real.scene.coordinator.semantic_bindings().len(),
            usize::from(!refuse_first),
            "the storage refusal exercises the actual admission consumer"
        );
        if refuse_first {
            // Refusal diagnostics are still staged at this boundary; the
            // published gaps cannot describe this uncommitted attempt yet.
            let snapshot = scene
                .real
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot();
            assert_eq!(snapshot.charged_bytes, snapshot.limit_bytes);
        }
        drop(hold);
        // The newest matching receipt on retry is Continued. It may support
        // admission, but cannot replace or recreate the original New.
        let mut raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
        crate::inventory::bind_semantic_callers_for_test(
            &mut scene.real.scene.coordinator,
            &mut scene.real.lane,
            &mut raw,
            &scene.producers,
        )
        .expect("the retry retains that same original collected prefix");
        scene.real.h0.0.borrow_mut().collected = Some(raw);
        {
            let owned = scene.real.h0.0.borrow();
            assert_eq!(
                owned.last_refresh_observation,
                Some(ObserveOutcome::Continued)
            );
            assert!(owned.last_refresh_birth.is_none());
            let raw = owned.collected.as_ref().unwrap();
            assert!(raw.h0_identity() == original_quantum);
            assert_eq!(raw.pending_h0_records(), retained_records);
        }
        assert!(
            scene
                .drain
                .consumption_cut()
                .unwrap()
                .same_boundary(&original_boundary),
            "refresh/retry must not poll or replace the collected cursor"
        );
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test(),
            roles,
            "refresh must not acknowledge or release any original raw role"
        );
        let binding = scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .expect("the retry admits through the original current receipt");
        assert!(Arc::ptr_eq(&binding.pin(), &original_pin));
        let endpoint = scene.real.h0.0.borrow().io.endpoint(0).unwrap();
        assert!(binding.provider_for_endpoint(endpoint).is_some());
        let batch = early_batch.unwrap_or_else(|| scene.real.tick());
        scene.prepare_batch(batch, 1);
        let current = scene
            .real
            .scene
            .coordinator
            .take_prepared_current_for_birth_test()
            .unwrap();
        let births = current
            .into_iter()
            .filter_map(|receipt| receipt.into_birth_candidate().ok())
            .collect::<Vec<_>>();
        assert_eq!(
            births.len(),
            1,
            "same original New must survive real bind/refresh/retry, stash merge and prepared move: tick_first={tick_first}, refuse_first={refuse_first}"
        );
        assert!(births[0].quantum == original_quantum);
        assert!(Arc::ptr_eq(births[0].receipt.original_pin(), &original_pin));
        assert_eq!(births[0].receipt.image(), image);
    }
}

#[test]
fn joint_collected_refresh_rejects_stale_or_stopped_owner() {
    fn assert_refused(
        scene: &mut JointScene,
        raw: &mut RawJointQuantum,
        reason: RawQuantumRefusal,
    ) {
        let before = {
            let owned = scene.real.h0.0.borrow();
            (
                owned.capture.positions.next_token,
                owned.io.script.now,
                owned.io.script.health.len(),
                owned.io.script.raises,
                owned.last_refresh_observation.clone(),
                raw.pending_h0_records(),
            )
        };
        let roles = scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test();
        scene.assert_claims(&[]);
        assert_eq!(
            crate::inventory::bind_semantic_callers_for_test(
                &mut scene.real.scene.coordinator,
                &mut scene.real.lane,
                raw,
                &scene.producers,
            ),
            Err(reason)
        );
        let owned = scene.real.h0.0.borrow();
        assert_eq!(
            (
                owned.capture.positions.next_token,
                owned.io.script.now,
                owned.io.script.health.len(),
                owned.io.script.raises,
                owned.last_refresh_observation.clone(),
                raw.pending_h0_records(),
            ),
            before,
            "refusal precedes any refresh audit, scan or raw delivery"
        );
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test(),
            roles
        );
        scene.assert_claims(&[]);
    }

    let mut scene = JointScene::for_audit(1);
    let pid = std::process::id();
    scene.bind(pid, image(71), &[0]);
    // Retain an actual earlier empty Raw, then advance its SAME owner's
    // frontier by ingesting the actual later completed call. No cut is reset.
    let mut stale = scene.collect_with_fault(&BirthFault);
    let original = stale.h0_identity();
    stale
        .validate_refresh(
            scene.real.scene.coordinator.joint_capture().adapter(),
            &scene.producers,
        )
        .unwrap();
    scene.push(pid, 0, "C_SignInit", 1);
    let raw = scene.prepare(1);
    let (_ingested, _) = scene.ingest(raw);
    assert_refused(&mut scene, &mut stale, RawQuantumRefusal::StaleFrontier);
    {
        let (adapter, model) = scene.real.scene.coordinator.joint_capture_mut().parts();
        let _ = adapter.stop(model);
    }
    assert_refused(&mut scene, &mut stale, RawQuantumRefusal::Stopped);
    assert!(stale.h0_identity() == original);
}

impl CanonicalFanoutScene {
    fn publication_step(
        &mut self,
        frame: &mut Option<IngestedJointQuantum>,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
        remaining: &mut usize,
    ) -> anyhow::Result<Option<crate::discovery::engine::inventory_coordinator::BatchReceipt>> {
        use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
        let h0 = self.scene.real.h0.clone();
        let mut births = NativeFrameBirths {
            h0: &h0,
            attached: &self.attached,
            retained: &mut self.births,
            seen: Vec::new(),
            unreadable: false,
        };
        let progress = self.scene.real.scene.coordinator.commit_joint_batch(
            &mut self.scene.real.lane,
            &self.scene.producers,
            frame,
            &mut births,
            fault,
            remaining,
        )?;
        Ok(match progress {
            JointCommitProgress::Pending => None,
            JointCommitProgress::Published(receipt) => Some(receipt),
        })
    }

    fn assert_publication_hidden(&self, old_revision: u64) {
        use crate::inventory_present::Presentation;
        let coordinator = &self.scene.real.scene.coordinator;
        assert!(coordinator.publication_pending());
        assert_eq!(coordinator.registry().published_revision(), old_revision);
        assert!(Presentation::try_capture(coordinator, "system", 1, 2, 1).is_err());
        assert!(Presentation::try_capture_dashboard(coordinator, "system", 1, 2, 1, 2, 1).is_err());
        // Legacy entrypoints share the pre-read guard while the ordinary
        // lane remains inactive. They cannot construct a partial snapshot.
        for dashboard in [false, true] {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if dashboard {
                        Presentation::capture_dashboard(coordinator, "system", 1, 2, 1, 2, 1)
                    } else {
                        Presentation::capture(coordinator, "system", 1, 2, 1)
                    }
                }))
                .is_err()
            );
        }
    }

    fn complete_publication(
        &mut self,
        frame: &mut Option<IngestedJointQuantum>,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
        old_revision: u64,
    ) -> crate::discovery::engine::inventory_coordinator::BatchReceipt {
        // Every slice shares one unit across all actual feeds/effects. The
        // fixture has <128 transitions, so this also detects stranded heads.
        for _ in 0..256 {
            let mut remaining = 1;
            if let Some(receipt) = self
                .publication_step(frame, fault, &mut remaining)
                .expect("same original publication remains runnable")
            {
                assert!(frame.is_none(), "only actual disposal consumes the frame");
                assert!(!self.scene.real.scene.coordinator.publication_pending());
                assert_eq!(receipt.registry_published, old_revision + 1);
                return receipt;
            }
            self.assert_publication_hidden(old_revision);
        }
        panic!("same original publication must reach its real finished boundary")
    }
}

/// Catches registration selecting permanent S1Only before a genuine receipt
/// arrives, publishing an empty first head, or exposing an applied partial view.
#[test]
fn joint_first_real_birth_publishes_one_revision() {
    use crate::inventory_present::Presentation;
    for (policy, joint) in [
        (PublicationReceipts::All, 2),
        (PublicationReceipts::Missing, 0),
        (PublicationReceipts::Capacity(1), 1),
    ] {
        let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
            1,
            &["C_CreateObject", "C_SignInit"],
            policy,
        );
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().joint_feeds(), 0);
        let old_revision = coordinator.registry().published_revision();
        let old_text = format!("{:?}", fixture.published_before);
        assert!(fixture.published_before.instances.is_empty());
        let claims = coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        assert_eq!(
            claims.0, joint,
            "selected originals stay claimed; actual S1Only negatives already dispose their own"
        );
        let mut frame = Some(original);
        let receipt = fixture.complete_publication(&mut frame, &BirthFault, old_revision);
        assert!(receipt.registry_applied > 0);
        assert_eq!(format!("{:?}", fixture.published_before), old_text);
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().joint_feeds(), joint);
        let feeds = fixture.feeds();
        assert_eq!(feeds.len(), 2, "denied receipt does not drop an admission");
        assert_eq!(
            feeds.iter().map(|feed| feed.reduced).sum::<u64>(),
            joint as u64
        );
        assert!(feeds.iter().all(|feed| feed.staged == 0));
        for feed in feeds {
            assert_eq!(fixture.s1_counts(feed.id), (1, 0, 0, 0, 0));
        }
        let published = Presentation::try_capture(coordinator, "system", 1, 3, 1).unwrap();
        assert_eq!(published.instances.len(), 2);
        assert_eq!(published.semantic_edges.len(), 2);
        assert!(
            published
                .semantic_edges
                .iter()
                .all(|edge| edge.api_returns == Some(1))
        );
        assert_eq!(coordinator.reference_h3_audit_state(), (1, false));
        fixture.scene.assert_claims(&[]);
        assert_eq!(
            coordinator.joint_capture().ledger().roles_for_test()[..4],
            [0, 0, 0, 0]
        );
    }
}

/// A real physical tail must join the one original H3/audit before any
/// claim/stage decision. A new tail minted at commit cannot replace it later.
#[test]
fn joint_physical_tail_precedes_claims_and_one_audit() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    struct NativeFault(SharedH0);
    impl crate::semantics_objects::journal::FaultEpoch for NativeFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            let value = self.0.0.borrow().io.script.last_health.fault;
            if value > u64::from(u32::MAX) {
                Err(crate::semantics_objects::journal::FaultReadError::Saturated)
            } else {
                Ok(value)
            }
        }
    }
    let native = NativeFault(fixture.scene.real.h0.clone());
    let caller = fixture.births[0].0;
    let before = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    assert_eq!(before.objects.len(), 2);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_mark_tail(caller);
    fixture.push_two("C_SignInit", 2);
    let raw = fixture.scene.collect_with_fault(&native);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    let mut raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(batch);
    coordinator
        .prepare_joint_publication(
            false,
            &mut fixture.scene.real.lane,
            &mut raw,
            &fixture.scene.producers,
        )
        .unwrap();
    coordinator
        .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
        .unwrap();
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original physical-tail collection: {reason:?}"));
    while coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .is_some()
    {}
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    let frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &native);
    assert!(
        matches!(
            frame.audit_for_test().h3_for_test(),
            H3DispositionEvidence::StagedLoss { .. }
        ),
        "the original audit must own the real physical cut, not a later replacement H3"
    );
    let failure = frame
        .failure_for_test()
        .expect("actual original physical loss");
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::H3Loss,
        "the physical cut is H3 loss; the independent H3 gap wins over the moved fault cell"
    );
    for object in &before.objects {
        assert!(failure.effects.effects.iter().any(|effect| matches!(effect,
            ObjectEffect::Retired { object: id, reason: ObjectGap::OutcomeLost } if *id == object.id)));
    }
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.reference_h3_audit_state(), (2, false));
    let revision = coordinator.registry().published_revision();
    let before_feeds = fixture.feeds();
    fixture.complete_publication(&mut Some(frame), &native, revision);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.reference_h3_audit_state(),
        (2, false),
        "no second H3 take or stranded replacement"
    );
    let after = coordinator.joint_capture().model().project();
    for object in &before.objects {
        assert_eq!(
            after.object(object.id).unwrap().lifetime,
            Lifetime::Retired(ObjectGap::OutcomeLost)
        );
    }
    assert_eq!(
        fixture.feeds().iter().map(|feed| feed.reduced).sum::<u64>(),
        before_feeds.iter().map(|feed| feed.reduced).sum::<u64>()
    );
    fixture.scene.assert_claims(&[]);
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test()[..4],
        [0, 0, 0, 0]
    );
}

/// Catches a retry repeating original admission, physical publication,
/// diagnostics, H9 reduction, or silently applying a later staged batch.
#[test]
fn joint_publication_retry_does_not_repeat_admission_or_reducer() {
    use crate::inventory_diagnostics::{
        CaptureOutcome, CaptureSettlement, DiagnosticConfig, DiagnosticOutcome,
        RetainedIdentityView,
    };
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_inputs(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
        true,
        true,
    );
    let caller = fixture.births[0].0;
    let module_key = fixture.scene.real.modules[0].0.clone();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let module = coordinator.registry().module_id_for(&module_key).unwrap();
    coordinator
        .enable_diagnostics(DiagnosticConfig::default())
        .unwrap();
    coordinator
        .registry_mut()
        .note_counted_use(None, caller, &module_key, 7, 1, 2, 0);
    let old_revision = coordinator.registry().published_revision();
    let claims = coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    assert_eq!(claims.0, 2);
    let mut frame = Some(original);
    let mut remaining = 1;
    let mut zero = 0;
    assert!(
        fixture
            .publication_step(&mut frame, &BirthFault, &mut zero)
            .unwrap()
            .is_none()
    );
    fixture.assert_publication_hidden(old_revision);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator
            .registry()
            .edge(caller, module)
            .unwrap()
            .entry_count,
        7
    );
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.reduced == 0 && feed.staged == 1)
    );
    // The next batch stays in the original staging Vec, without being folded
    // into the already-applied phase by either the Joint or legacy paths.
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator
        .registry_mut()
        .note_counted_use(None, caller, &module_key, 4, 3, 4, 7);
    assert!(coordinator.commit_batch(true).is_err());
    assert!(
        coordinator
            .commit_batch_with_semantics(true, Some(&mut fixture.scene.real.lane))
            .is_err()
    );
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| coordinator
            .registry_mut()
            .publish()))
        .is_err()
    );
    for _ in 0..3 {
        let feeds = fixture.feeds();
        let claims = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        assert!(
            fixture
                .publication_step(&mut frame, &BirthFault, &mut zero)
                .unwrap()
                .is_none()
        );
        fixture.assert_publication_hidden(old_revision);
        assert_eq!(fixture.feeds(), feeds);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .edge(caller, module)
                .unwrap()
                .entry_count,
            7
        );
    }
    let (mut foreign, foreign_frame) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let mut foreign_frame = Some(foreign_frame);
    let foreign_id = foreign_frame.as_ref().unwrap().identity();
    assert!(
        fixture
            .publication_step(&mut foreign_frame, &BirthFault, &mut remaining)
            .is_err()
    );
    assert!(foreign_frame.as_ref().unwrap().identity() == foreign_id);
    fixture.assert_publication_hidden(old_revision);
    let first = fixture.complete_publication(&mut frame, &BirthFault, old_revision);
    let feeds = fixture.feeds();
    assert!(
        feeds
            .iter()
            .all(|feed| feed.reduced == 1 && feed.staged == 0)
    );
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator
            .registry()
            .edge(caller, module)
            .unwrap()
            .entry_count,
        7
    );
    let next = coordinator.commit_batch(false).unwrap();
    assert_eq!(next.registry_published, first.registry_published + 1);
    assert_eq!(
        coordinator
            .registry()
            .edge(caller, module)
            .unwrap()
            .entry_count,
        11
    );
    assert_eq!(fixture.feeds(), feeds);
    let finished = fixture
        .scene
        .real
        .scene
        .coordinator
        .take_diagnostics(DiagnosticOutcome {
            capture_outcome: CaptureOutcome::Completed,
            capture_settlement: CaptureSettlement::Settled,
        })
        .unwrap();
    struct Identities<'a, S: crate::discovery::caller_registry::ProcessSource>(
        &'a crate::discovery::engine::inventory_coordinator::InventoryCoordinator<S>,
    );
    impl<S: crate::discovery::caller_registry::ProcessSource> RetainedIdentityView
        for Identities<'_, S>
    {
        fn application(&self, caller: u32) -> Option<&str> {
            self.0
                .adapter()
                .record(CallerId(caller))?
                .exe
                .as_ref()?
                .path
                .as_deref()
        }
        fn module(&self, module: u32) -> Option<&str> {
            self.0
                .registry()
                .module(crate::discovery::caller_registry::ModuleId(module))?
                .paths
                .first()
                .map(String::as_str)
        }
    }
    let mut bytes = Vec::new();
    finished
        .write_jsonl(
            &mut bytes,
            &Identities(&fixture.scene.real.scene.coordinator),
            || false,
        )
        .unwrap();
    let rows = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|row| row["kind"] == "publication")
        .collect::<Vec<_>>();
    assert_eq!(
        rows.len(),
        2,
        "one observer call for each original mutation, never each retry"
    );
    assert_eq!(
        (
            rows[0]["staged"].as_u64(),
            rows[0]["base"].as_u64(),
            rows[0]["edge_total"].as_u64()
        ),
        (Some(7), Some(0), Some(7))
    );
    assert_eq!(
        (
            rows[1]["staged"].as_u64(),
            rows[1]["base"].as_u64(),
            rows[1]["edge_total"].as_u64()
        ),
        (Some(4), Some(7), Some(11))
    );
    let foreign_revision = foreign
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    foreign.complete_publication(&mut foreign_frame, &BirthFault, foreign_revision);
}
