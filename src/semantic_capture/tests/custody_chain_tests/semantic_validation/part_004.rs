
#[test]
fn joint_prepared_current_receipt_budget_includes_held_provider_allocations() {
    use crate::inventory_semantics::SemanticRefusal;
    use crate::semantics_objects::journal::H3DispositionEvidence;

    let pid = std::process::id();
    let mut healthy = RealScene::new(1);
    healthy.bind(pid, image(7), 0);
    healthy.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    let batch = healthy.collected_tick();
    healthy.scene.coordinator.stage_semantic_batch(batch);
    let healthy_before = healthy
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    healthy
        .scene
        .coordinator
        .prepare_staged_semantic_batch(&mut healthy.lane, None)
        .unwrap();
    let short_path_budget = healthy
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes
        - healthy_before.charged_bytes;
    let receipts = healthy
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts();
    assert_eq!(receipts.len(), 1, "one genuine current H0 partition");
    let short_watched_bytes = receipts[0]
        .watched()
        .retained_copy_allocation_charge()
        .unwrap();
    assert!(short_watched_bytes > 0);
    healthy.scene.coordinator.dispose_prepared_claims_s1();
    assert!(
        healthy
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        healthy
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&healthy.lane)
    );
    assert_eq!(
        healthy
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        healthy_before.charged_bytes,
        "successful retention refunds all original storage"
    );

    // This has the same ELF, physical-key digest and one-call shape. Only
    // the genuinely opened provider's independently cloned paths grow.
    let dir = tempfile::tempdir().unwrap();
    let mut provider_dir = dir.path().to_owned();
    for index in 0..16 {
        provider_dir.push(format!("{index:02}-{}", "p".repeat(210)));
    }
    std::fs::create_dir_all(&provider_dir).unwrap();
    let provider = provider_dir.join("provider.so");
    crate::discovery::identity::write_fixture_library(&provider);
    let mut limited = RealScene::from_held(HeldProviders::from_paths(dir, &[provider]));
    limited.bind(pid, image(7), 0);
    limited.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    let batch = limited.collected_tick();
    assert_eq!(limited.h0.0.borrow().last_calls.len(), 1);
    let long_watched_bytes = limited.h0.0.borrow().io.watched[0]
        .retained_copy_allocation_charge()
        .unwrap();
    assert!(
        long_watched_bytes > short_path_budget,
        "the actual watched strings alone must exceed this retained handoff budget"
    );
    limited.scene.coordinator.stage_semantic_batch(batch);
    let before = limited
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    limited
        .scene
        .coordinator
        .registry_mut()
        .reference_semantic_resource_limit(before.charged_bytes + short_path_budget);
    assert!(matches!(
        limited
            .scene
            .coordinator
            .prepare_staged_semantic_batch(&mut limited.lane, None),
        Err(SemanticRefusal::ProviderStorage)
    ));
    let refused = limited
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    assert_eq!(refused.charged_bytes, before.charged_bytes);
    assert_eq!(refused.refused, before.refused + 1);
    assert!(
        limited
            .scene
            .coordinator
            .prepared_semantic_batch()
            .is_none()
    );
    assert!(
        !limited
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        !limited
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&limited.lane)
    );
    assert!(matches!(
        limited.scene.coordinator.take_h3_disposition(),
        H3DispositionEvidence::Clean {
            staged_max: 1,
            pending_floor: None
        }
    ));
    // Isolate the retained-handoff reservation from the S1 reducer's own
    // later reservations; the original was already staged by refusal.
    limited
        .scene
        .coordinator
        .registry_mut()
        .reference_semantic_resource_limit(before.limit_bytes);
    limited
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut limited.lane))
        .unwrap();
    assert!(
        limited
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| {
                gap.subject == "semantic handoff storage refused"
                    && gap.reason == "semantic_resource_capacity"
            })
    );
    let rows = operation_edge_rows(&limited.scene);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].0,
        Some(1),
        "refusal preserves the original direct S1 call"
    );
}

#[test]
fn joint_prepared_batch_claim_refusal_and_stage_cursors_do_not_replay() {
    joint_handoff::claim_refusal_and_staging_regression();
}

#[test]
fn semantic_validation_single_held_provider_completes() {
    let mut fixture = RealScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), 0);
    fixture.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    fixture.enqueue(pid, 0, "C_Sign", 0, 0);
    let batch = fixture.tick();
    fixture.publish(batch);
    assert_eq!(
        operation_edge_rows(&fixture.scene),
        vec![(Some(2), 0, false, 1, 1)]
    );
}

#[test]
fn semantic_validation_two_held_providers_never_attribute_b_to_a() {
    let mut fixture = RealScene::new(2);
    assert_ne!(
        fixture.modules[0].0, fixture.modules[1].0,
        "equal-content copies have distinct physical keys"
    );
    let pid = std::process::id();
    fixture.bind(pid, image(7), 0);
    fixture.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    fixture.enqueue(pid, 0, "C_Sign", 0, 0);
    fixture.enqueue(pid, 1, "C_SignInit", 0x0001, 0);
    fixture.enqueue(pid, 1, "C_Sign", 0, 0x21);
    let batch = fixture.tick();
    // Both physical files have independently accepted, held H0 receipts.
    assert_eq!(fixture.h0.0.borrow().capture.router.instances_minted(), 2);
    fixture.publish(batch);
    let module_a = fixture
        .scene
        .coordinator
        .registry()
        .module_id_for(&fixture.modules[0].0)
        .unwrap();
    let rows_a: Vec<_> = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter(|row| row.module == module_a)
        .collect();
    assert_eq!(
        rows_a
            .iter()
            .map(|row| row.api_returns.unwrap_or(0))
            .sum::<u64>(),
        2,
        "provider B's returns must never be labeled with provider A's physical module"
    );
    assert!(
        rows_a.iter().all(|row| row
            .semantics
            .as_ref()
            .is_none_or(|s| !s.mechanisms().contains_key(&0x0001))),
        "provider B's distinct mechanism must never be attributed to A"
    );
}

fn validation_loss_case(failure: ValidationFailure) {
    let mut fixture = RealScene::new(1);
    let pid = std::process::id();
    let caller = fixture.bind(pid, image(7), 0);
    fixture.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    let batch = fixture.tick();
    fixture.publish(batch);
    assert_eq!(
        operation_edge_rows(&fixture.scene),
        vec![(Some(1), 0, false, 1, 0)]
    );
    assert!(
        fixture
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .has_live_operations()
    );
    fixture.refresh(caller, 0);
    fixture.enqueue(pid, 0, "C_Sign", 0, 0);
    let batch = fixture.tick();
    fixture.inject_validation(1, failure);
    fixture.publish(batch);
    {
        let h0 = fixture.h0.0.borrow();
        let scopes: Vec<_> = h0
            .validation_negatives
            .iter()
            .map(|(scope, _)| *scope)
            .collect();
        let expected = match failure {
            // The failed native read permanently closes coverage and raises
            // the fault epoch. The next genuine receipt audits that new era.
            ValidationFailure::NativeRead => vec!["coverage_failed", "fault_era"],
            ValidationFailure::Fault | ValidationFailure::Sticky => vec!["fault_era"],
        };
        assert_eq!(scopes, expected);
        let positions: Vec<_> = h0
            .validation_negatives
            .iter()
            .map(|(_, position)| {
                position.expect("each distinct validation loss owns a timeline position")
            })
            .collect();
        assert!(positions.iter().all(|position| *position != 0));
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }
    let edge = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert!(
        edge.lossy,
        "{failure:?}: validation loss must publish in this same commit"
    );
    assert!(edge.reasons.contains(&InstanceReason::SemanticLoss));
    let reducer = edge.semantics.as_ref().unwrap();
    assert_eq!(
        reducer.unknown(),
        1,
        "the previously published operation ends unknown immediately"
    );
    assert!(!reducer.has_live_operations());
    assert_eq!(edge.api_returns, Some(2));
    assert_eq!(edge.historical_only_returns, 1);
    assert_eq!(reducer.completed(), 0);
}

#[test]
fn semantic_validation_fault_loss_publishes_before_next_tick() {
    validation_loss_case(ValidationFailure::Fault);
}

#[test]
fn semantic_validation_sticky_loss_publishes_before_next_tick() {
    validation_loss_case(ValidationFailure::Sticky);
}

#[test]
fn semantic_validation_native_read_loss_publishes_before_next_tick() {
    validation_loss_case(ValidationFailure::NativeRead);
}

#[test]
fn semantic_validation_later_receipt_fault_fences_earlier_same_batch_coverage() {
    let mut fixture = RealScene::new(2);
    let pid = std::process::id();
    let caller = fixture.bind(pid, image(7), 0);
    fixture.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    let batch = fixture.tick();
    fixture.publish(batch);
    fixture.refresh(caller, 0);
    fixture.refresh(caller, 1);
    fixture.enqueue(pid, 0, "C_Sign", 0, 0);
    let batch = fixture.tick();
    // The Joined-call scan precedes the two stashed refreshes: A, A, B.
    // Fault B's receipt after both proofs for A have actually validated.
    let validations_before = fixture.h0.0.borrow().validations;
    fixture.inject_validation(3, ValidationFailure::Fault);
    fixture.publish(batch);
    assert_eq!(fixture.h0.0.borrow().validations - validations_before, 3);
    assert_eq!(fixture.h0.0.borrow().validation_negatives.len(), 1);
    let first = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    let reducer = first.semantics.as_ref().unwrap();
    assert_eq!(
        reducer.completed(),
        0,
        "a receipt validated earlier in the batch cannot complete across the later H0 fault"
    );
    assert_eq!(reducer.unknown(), 1);
    assert!(first.lossy);
    assert_eq!(first.historical_only_returns, 1);
}

#[test]
fn semantic_validation_full_batch_preserves_calls_and_distinct_validation_loss() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let child = OwnedStoppedChild::new();
    let pid_b = child.id();
    let pid_a = std::process::id();
    let mut fixture = RealScene::new(1);
    let caller_a = fixture.bind(pid_a, image(7), 0);
    let caller_b = fixture.bind(pid_b, image(8), 0);
    fixture.enqueue(pid_a, 0, "C_SignInit", 0x000d, 0);
    fixture.enqueue(pid_b, 0, "C_SignInit", 0x0001, 0);
    let initial = fixture.tick();
    fixture.publish(initial);
    assert_eq!(
        operation_edge_rows(&fixture.scene),
        vec![(Some(1), 0, false, 1, 0), (Some(1), 0, false, 1, 0),]
    );

    // Exercise the consumer's declared 4096-outcome capacity. Every
    // record is uniquely minted by the same H0 timeline; aggregating these
    // reports is test-only boundary stress, not another production queue.
    let limit = crate::discovery::instances::MAX_INSTANCES;
    let mut outcomes = Vec::new();
    let mut current = Vec::new();
    let mut remaining = limit - 1;
    while remaining != 0 {
        let quantum = remaining.min(MAX_PENDING);
        for _ in 0..quantum {
            fixture.enqueue(pid_a, 0, "C_Sign", 0, 0);
        }
        let (owned, receipts, negatives) = fixture.tick().into_parts();
        assert!(negatives.is_empty());
        assert_eq!(owned.len(), quantum);
        assert!(owned.iter().all(|outcome| matches!(outcome,
            TickOutcome::Call(call) if matches!(call.route(), Route::Joined(_)))));
        assert_eq!(
            receipts.len(),
            1,
            "one actual Joined-partition scan per quantum"
        );
        outcomes.extend(owned);
        current.extend(receipts);
        remaining -= quantum;
    }
    fixture.refresh(caller_a, 0);
    {
        let mut h0 = fixture.h0.0.borrow_mut();
        h0.io.targets.get_mut(&pid_b).unwrap().1.exec_id = 2;
    }
    fixture.refresh(caller_b, 0);
    let (retirement, receipts, negatives) = fixture.tick().into_parts();
    assert!(negatives.is_empty());
    assert_eq!(
        receipts.len(),
        2,
        "the two explicit final refreshes remain distinct"
    );
    assert_eq!(retirement.len(), 1);
    assert!(
        matches!(&retirement[0], TickOutcome::Invalidation(invalidation)
        if matches!(invalidation.scope(), InvalidationScope::ImageRetired(retired) if *retired == image(8)))
    );
    outcomes.extend(retirement);
    current.extend(receipts);
    assert_eq!(outcomes.len(), limit);
    assert_eq!(current.len(), (limit - 1).div_ceil(MAX_PENDING) + 2);
    let batch = SemanticBatch::from_tick_report(
        fixture.lane.domain(),
        TickReport::scripted(outcomes, current),
        Vec::new(),
        now_ns(),
    )
    .unwrap();
    fixture.inject_validation(1, ValidationFailure::Fault);
    fixture.publish(batch);
    assert_eq!(fixture.h0.0.borrow().validation_negatives.len(), 1);
    let edges: Vec<_> = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .collect();
    let a = edges.iter().find(|row| row.caller == caller_a).unwrap();
    let b = edges.iter().find(|row| row.caller == caller_b).unwrap();
    assert_eq!(
        a.api_returns,
        Some(limit as u64),
        "a validation negative must not spend the bounded positive-call capacity"
    );
    assert_eq!(a.historical_only_returns, (limit - 1) as u64);
    assert_eq!(a.semantics.as_ref().unwrap().unknown(), 1);
    assert!(a.lossy && a.reasons.contains(&InstanceReason::SemanticLoss));
    assert!(
        b.reasons.contains(&InstanceReason::ImageRetired),
        "the distinct image negative must reach H2 beside the domain validation loss"
    );
    assert_eq!(b.semantics.as_ref().unwrap().unknown(), 1);
}

#[test]
fn semantic_validation_terminal_task_preserves_healthy_peer_before_its_barrier() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let child = OwnedStoppedChild::new();
    let pid_a = child.id();
    let pid_b = std::process::id();
    let mut fixture = RealScene::new(1);
    let caller_a = fixture.bind(pid_a, image(7), 0);
    let caller_b = fixture.bind(pid_b, image(8), 0);
    fixture.enqueue(pid_a, 0, "C_SignInit", 0x0001, 0);
    fixture.enqueue(pid_b, 0, "C_SignInit", 0x000d, 0);
    let batch = fixture.tick();
    fixture.publish(batch);
    assert_eq!(
        operation_edge_rows(&fixture.scene),
        vec![(Some(1), 0, false, 1, 0), (Some(1), 0, false, 1, 0),],
        "both real callers have independently published, live operations"
    );
    fixture.refresh(caller_b, 0);
    let pin_a = fixture.h0.0.borrow().io.targets[&pid_a].0.clone();
    // SAFETY: only this retained owned child is signaled. It remains
    // unreaped until its owner drops, so its pid cannot be reused here.
    assert_eq!(
        unsafe { libc::kill(pid_a as libc::pid_t, libc::SIGKILL) },
        0
    );
    assert!(pin_a.wait_ready(Some(Duration::from_secs(3))).unwrap());
    fixture.enqueue(pid_b, 0, "C_Sign", 0, 0);
    let batch = fixture.tick();
    {
        let h0 = fixture.h0.0.borrow();
        assert_eq!(
            h0.last_terminal_tasks.len(),
            1,
            "H0 minted one original-pidfd TaskRetired fact"
        );
        assert_eq!(h0.last_terminal_tasks[0].0, 7);
        let peer_position = h0
            .last_calls
            .iter()
            .find(|(caller_image, _)| *caller_image == image(8))
            .unwrap()
            .1;
        assert!(
            peer_position < h0.last_terminal_tasks[0].1,
            "the healthy peer return was collected before the dead task's barrier"
        );
    }
    fixture.publish(batch);
    let peer = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .find(|row| row.caller == caller_b)
        .unwrap();
    assert_eq!(peer.api_returns, Some(2));
    assert_eq!(
        peer.historical_only_returns, 0,
        "a different task's barrier cannot demote the healthy peer return"
    );
    assert!(!peer.lossy);
    let reducer = peer.semantics.as_ref().unwrap();
    assert_eq!(
        (reducer.started(), reducer.completed(), reducer.unknown()),
        (1, 1, 0)
    );
    let dead = fixture
        .scene
        .coordinator
        .registry()
        .instances()
        .find(|row| row.caller == caller_a)
        .unwrap();
    assert_eq!(
        dead.state,
        InstanceLifecycle::Retired,
        "a terminal task is permanently retired, with its own operation ended unknown"
    );
    let dead_edge = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .find(|row| row.caller == caller_a)
        .unwrap();
    assert!(dead_edge.lossy && dead_edge.reasons.contains(&InstanceReason::TaskRetired));
    let dead_reducer = dead_edge.semantics.as_ref().unwrap();
    assert_eq!((dead_reducer.completed(), dead_reducer.unknown()), (0, 1));
    assert!(!dead_reducer.has_live_operations());
    assert!(!peer.reasons.contains(&InstanceReason::TaskRetired));
}

#[test]
fn semantic_validation_global_fault_still_fences_two_real_callers() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let child = OwnedStoppedChild::new();
    let pid_a = child.id();
    let pid_b = std::process::id();
    let mut fixture = RealScene::new(1);
    let caller_a = fixture.bind(pid_a, image(7), 0);
    let caller_b = fixture.bind(pid_b, image(8), 0);
    fixture.enqueue(pid_a, 0, "C_SignInit", 0x0001, 0);
    fixture.enqueue(pid_b, 0, "C_SignInit", 0x000d, 0);
    let batch = fixture.tick();
    fixture.publish(batch);
    assert_eq!(
        operation_edge_rows(&fixture.scene),
        vec![(Some(1), 0, false, 1, 0), (Some(1), 0, false, 1, 0),]
    );
    fixture
        .h0
        .0
        .borrow_mut()
        .io
        .script
        .health
        .push_back(Ok(Health {
            fault: 1,
            sticky: 0,
        }));
    fixture.refresh(caller_a, 0);
    fixture.refresh(caller_b, 0);
    let batch = fixture.tick();
    fixture.publish(batch);
    let old: Vec<_> = fixture
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter(|row| row.api_returns == Some(1))
        .collect();
    assert_eq!(old.len(), 2);
    for edge in old {
        assert!(edge.lossy && edge.reasons.contains(&InstanceReason::SemanticLoss));
        let reducer = edge.semantics.as_ref().unwrap();
        assert_eq!(
            (reducer.completed(), reducer.unknown()),
            (0, 1),
            "the real H0 fault era ends both original operations unknown"
        );
        assert!(!reducer.has_live_operations());
    }
}
