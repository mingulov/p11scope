
#[test]
fn joint_machine_absence_storage_precedes_query_and_refunds_owned_overlap() {
    for refusal in ["healthy", "retained-overlap", "query"] {
        let refuse = refusal != "healthy";
        let mut fixture = MachineScene::absence_scene(3);
        fixture.wait_absence(1);
        let before_reads = fixture.native.absence_reads.len();
        let reserve = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        let (old, new, nested) = fixture
            .machine
            .next_absence_allocation_for_test(
                &fixture.scene.real.lane,
                &fixture.scene.real.scene.coordinator,
            )
            .unwrap();
        assert!(old > 0 && new > old && nested > 0);
        let query = crate::attach::image_query::absence_query_storage_bytes(
            1,
            nested,
            fixture.scene.real.lane.subset().plan().slots.len() * 2,
        )
        .unwrap();
        assert!(query > 8 * 1024 * 1024);
        assert!(query < crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT);
        let snapshot = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot();
        let hold = refuse.then(|| {
            let remaining = if refusal == "query" {
                // Retention's real old allocation refunds AFTER the resize;
                // then exactly query-1 bytes remain for the actual query lease.
                new - old + nested + query - 1
            } else {
                new - old + nested
            };
            reserve
                .reserve(snapshot.limit_bytes - snapshot.charged_bytes - remaining)
                .unwrap()
        });
        if refuse {
            let pending = fixture.pending_absence(1).unwrap();
            let original = (
                pending.capture,
                Arc::as_ptr(&pending.pin),
                pending.proof.fence(),
            );
            let mut refused = false;
            for _ in 0..128 {
                match fixture.service(1) {
                    Err(SemanticRefusal::ProviderStorage) => {
                        refused = true;
                        break;
                    }
                    Err(reason) => panic!("unexpected absence reservation refusal: {reason:?}"),
                    Ok(_) => {}
                }
            }
            assert!(
                refused,
                "{refusal}: the actual reservation must refuse before native acquisition"
            );
            assert_eq!(
                fixture.native.absence_reads.len(),
                before_reads,
                "{refusal}: full retained overlap and the full query bound precede the callback"
            );
            let pending = fixture.pending_absence(1).unwrap();
            assert_eq!(
                (
                    pending.capture,
                    Arc::as_ptr(&pending.pin),
                    pending.proof.fence()
                ),
                original
            );
            assert!(fixture.pending_absence(2).is_none());
        } else {
            fixture.wait_absence(2);
            assert!(fixture.native.absence_reads.len() > before_reads);
        }
        drop(hold);
        let charged = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes;
        let owned = fixture.machine.retained_storage_for_test();
        assert!(owned > 0);
        drop(fixture.machine);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes,
            charged - owned
        );
    }
}

/// Reverting the machine to a 1024-total-wire guard leaves END(1) unread.
#[test]
fn joint_machine_begin_prefix_crosses_1024_before_real_end() {
    let mut fixture = MachineScene::new(1);
    fixture.scene.drain.source_mut().bound = 1_025;
    let pid = std::process::id();
    let (begin, first_end) = fixture.scene.encoded(pid, 0, "C_CreateObject", 1);
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    fixture.service(1).unwrap();
    let identity = fixture
        .machine
        .retained_raw_for_test()
        .unwrap()
        .h0_identity();
    // The actual scripted ring holds512 records. Stream through that same
    // producer/cursor in bounded chunks rather than invent an overfull cut.
    for chunk in (2..=1_024).collect::<Vec<_>>().chunks(256) {
        for sequence in chunk {
            let (begin, _) = fixture.scene.encoded(pid, 0, "C_CreateObject", *sequence);
            fixture.scene.drain.source_mut().push_record(begin.to_vec());
        }
        fixture.service(chunk.len()).unwrap();
        assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
        assert!(
            fixture
                .machine
                .retained_raw_for_test()
                .unwrap()
                .h0_identity()
                == identity
        );
    }
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(first_end.to_vec());
    fixture.service(1).unwrap();
    let raw = fixture.machine.retained_raw_for_test().unwrap();
    assert!(raw.h0_identity() == identity);
    assert_eq!(
        raw.pending_h0_records(),
        1,
        "the genuine wire1025 END reached the same Raw"
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.semantic_bindings().len(), 0);
    assert!(fixture.native.preparations.is_empty());
    assert_eq!(coordinator.reference_h3_audit_state(), (0, false));
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    assert_eq!((roles[0], roles[1], roles[2], roles[3]), (1_024, 0, 0, 0));
}

/// The true 4096-wire owner holds its original memberships on refusal; the
/// next physical record cannot enter the full allocation or a replacement.
#[test]
fn joint_machine_full_raw_capacity_preserves_n_plus_one() {
    let mut fixture = MachineScene::new(1);
    fixture.scene.drain.source_mut().bound = 4_097;
    let mut identity = None;
    for chunk in (1..=4_096).collect::<Vec<_>>().chunks(256) {
        for sequence in chunk {
            let (begin, _) =
                fixture
                    .scene
                    .encoded(std::process::id(), 0, "C_CreateObject", *sequence);
            fixture.scene.drain.source_mut().push_record(begin.to_vec());
        }
        assert_eq!(
            fixture.service(chunk.len()).unwrap(),
            crate::inventory_semantics::JointServiceProgress::Pending
        );
        assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
        let actual = fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_identity();
        if let Some(first) = identity {
            assert!(first == actual);
        } else {
            identity = Some(actual);
        }
    }
    let identity = identity.unwrap();
    let (next, _) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_CreateObject", 4_097);
    fixture.scene.drain.source_mut().push_record(next.to_vec());
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 1);
    let boundary = fixture.scene.drain.consumption_cut().unwrap();
    let coordinator = &fixture.scene.real.scene.coordinator;
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    assert_eq!((roles[0], roles[1], roles[2], roles[3]), (4_096, 0, 0, 0));
    let reserve = coordinator.registry().semantic_storage_reserver();
    let snapshot = coordinator.registry().semantic_resource_snapshot();
    let hold = reserve
        .reserve(snapshot.limit_bytes - snapshot.charged_bytes)
        .unwrap();
    fixture.service(1).unwrap();
    assert!(fixture.machine.report_preparation_pending_for_test());
    assert_eq!(fixture.service(1), Err(SemanticRefusal::ProviderStorage));
    assert!(
        fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_identity()
            == identity
    );
    assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 1);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert_eq!(coordinator.reference_h3_audit_state(), (0, false));
    assert_eq!(coordinator.semantic_bindings().len(), 0);
    assert!(fixture.native.rows.is_empty());
    drop(hold);
    assert_eq!(
        coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        snapshot.charged_bytes
    );
}

/// A payload estimate must not clone watched Entry text before the pool can
/// cover the retained report. The actual healthy path still reaches Joint.
#[test]
fn joint_machine_report_precharge_refuses_before_watched_copy() {
    for refuse in [true, false] {
        let mut fixture = MachineScene::new(1);
        fixture
            .scene
            .push(std::process::id(), 0, "C_CreateObject", 1);
        for _ in 0..16 {
            fixture.service(1).unwrap();
            if fixture.machine.report_preparation_pending_for_test() {
                break;
            }
        }
        assert!(fixture.machine.report_preparation_pending_for_test());
        let identity = fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_identity();
        let boundary = fixture.scene.drain.consumption_cut().unwrap();
        let coordinator = &fixture.scene.real.scene.coordinator;
        let snapshot = coordinator.registry().semantic_resource_snapshot();
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        let reserve = coordinator.registry().semantic_storage_reserver();
        let hold = refuse.then(|| {
            reserve
                .reserve(snapshot.limit_bytes - snapshot.charged_bytes)
                .unwrap()
        });
        let (result, allocations, bytes) =
            crate::test_alloc::count_allocs_during(|| fixture.service(1));
        if refuse {
            assert_eq!(result, Err(SemanticRefusal::ProviderStorage));
            assert_eq!(
                (allocations, bytes),
                (0, 0),
                "the exhausted real pool refuses before any watched Entry copy"
            );
            let coordinator = &fixture.scene.real.scene.coordinator;
            assert!(
                fixture
                    .machine
                    .retained_raw_for_test()
                    .unwrap()
                    .h0_identity()
                    == identity
            );
            assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
            assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
            assert_eq!(coordinator.reference_h3_audit_state(), (0, false));
            assert_eq!(coordinator.semantic_bindings().len(), 0);
            assert!(fixture.native.preparations.is_empty());
        } else {
            result.unwrap();
            assert!(allocations >= 3);
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .semantic_resource_snapshot()
                    .charged_bytes
                    > snapshot.charged_bytes
            );
            fixture.published();
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .joint_feeds(),
                1
            );
            assert_eq!(fixture.reduced(), [1]);
        }
        drop(hold);
    }
}

/// A physical requester needs a finite original negative even when the first
/// native BEGIN has no admission/grant. No END, birth or positive is invented.
#[test]
fn joint_machine_begin_only_request_publishes_original_negative() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    let mut fixture = MachineScene::new(1);
    let (begin, _) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_CreateObject", 1);
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.machine.begin_commit(true).unwrap();
    let mut observed_original_negative = false;
    let mut published = false;
    for _ in 0..128 {
        let progress = fixture.service(1).unwrap();
        if let Some(disposed) = fixture.machine.retained_negative_for_test() {
            assert_eq!(disposed.reason(), RawDisposeReason::NoAdmission);
            assert!(disposed.failure().is_some());
            observed_original_negative = true;
        }
        if progress == crate::inventory_semantics::JointServiceProgress::Published {
            published = true;
            break;
        }
    }
    assert!(observed_original_negative && published);
    assert!(matches!(
        fixture.poll_commit(0).unwrap(),
        JointCommitProgress::Published(_)
    ));
    assert!(matches!(
        fixture.poll_commit(0).unwrap(),
        JointCommitProgress::Pending
    ));
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().published_revision(), revision + 1);
    assert_eq!(coordinator.registry().joint_feeds(), 0);
    assert!(
        coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.feed.reduced() == 0)
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test()[..4],
        [0, 0, 0, 0]
    );
    assert!(
        coordinator
            .joint_capture()
            .model()
            .project()
            .objects
            .is_empty()
    );
    assert!(fixture.native.rows.is_empty());
}

/// Sorted fingerprint of every published gap row with its repeat count.
fn gap_fingerprint(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    let registry = coordinator.registry();
    let mut rows: Vec<String> = registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .map(|(gap, repeats)| format!("{gap:?} x{repeats}"))
        .collect();
    rows.sort();
    rows.push(format!("suppressed={}", registry.gaps_suppressed()));
    rows
}

/// Per-edge call facts: api returns, reduced, started, completed.
type EdgeCallFacts = (Option<u64>, u64, Option<u64>, Option<u64>);

/// Sorted per-edge call facts: api returns, reduced, started, completed.
fn edge_call_facts(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<EdgeCallFacts> {
    let mut facts: Vec<_> = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| {
            (
                record.api_returns,
                record.feed.reduced(),
                record.semantics.as_ref().map(|edge| edge.started()),
                record.semantics.as_ref().map(|edge| edge.completed()),
            )
        })
        .collect();
    facts.sort();
    facts
}

/// Demandless idle service with an empty drain publishes nothing: no
/// revision, no H3 take, no replay, no gaps. The live first-birth
/// cell's idle loop relies on this whenever no ambient records land.
#[test]
fn joint_machine_idle_service_without_records_publishes_nothing() {
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let h3 = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_audit_state();
    let reduced = fixture.reduced();
    let edges = edge_call_facts(&fixture.scene.real.scene.coordinator);
    let gaps = gap_fingerprint(&fixture.scene.real.scene.coordinator);
    let claims = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test()
        .0;
    let roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    for _ in 0..3 {
        let progress = fixture.service(64).unwrap();
        assert_eq!(
            progress,
            crate::inventory_semantics::JointServiceProgress::Pending,
            "an empty idle service never publishes"
        );
        let reduced_now = fixture.reduced();
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().published_revision(), revision);
        assert_eq!(coordinator.reference_h3_audit_state(), h3);
        assert_eq!(reduced_now, reduced);
        assert_eq!(edge_call_facts(coordinator), edges);
        assert_eq!(gap_fingerprint(coordinator), gaps);
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .0,
            claims
        );
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    }
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
}

/// Demandless idle service WITH new non-call (FORK lifecycle) records
/// legally publishes exactly once: one revision, one H3 take, and zero
/// call facts — no api/reduced/started/completed movement, no gaps.
/// This is the live first-birth cell's idle publish: ambient task
/// records collected without a demand are real new facts, not silence.
#[test]
fn joint_machine_idle_service_with_fork_records_publishes_without_call_facts() {
    use p11scope_ebpf_common::{Event, event_type};
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let h3 = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_audit_state();
    let reduced = fixture.reduced();
    let edges = edge_call_facts(&fixture.scene.real.scene.coordinator);
    let gaps = gap_fingerprint(&fixture.scene.real.scene.coordinator);
    let claims = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test()
        .0;
    let roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    for (index, child) in [1001u32, 1002].into_iter().enumerate() {
        let fork = Event {
            event_type: event_type::FORK,
            pid_tgid: (u64::from(child) << 32) | u64::from(child),
            session: u64::from(child),
            ts_ns: 2_000_000 + index as u64,
            ..Event::default()
        };
        fixture
            .scene
            .drain
            .source_mut()
            .push_record(crate::events::event_bytes(&fork));
    }
    let mut publishes = 0u32;
    for _ in 0..512 {
        let progress = fixture.service(1).unwrap();
        if progress == crate::inventory_semantics::JointServiceProgress::Published {
            publishes += 1;
            break;
        }
    }
    assert_eq!(
        publishes, 1,
        "two fork records publish exactly once without a demand"
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    let reduced_now = fixture.reduced();
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.registry().published_revision(),
        revision + 1,
        "the fork records publish one revision"
    );
    assert_eq!(
        coordinator.reference_h3_audit_state(),
        (h3.0 + 1, h3.1),
        "one H3 take per publish, no new pending"
    );
    assert_eq!(reduced_now, reduced, "fork records replay nothing");
    assert_eq!(edge_call_facts(coordinator), edges);
    assert_eq!(gap_fingerprint(coordinator), gaps);
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        claims
    );
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
}

#[test]
fn joint_machine_routes_first_birth_to_actual_registry() {
    let mut fixture = MachineScene::new(1);
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published();
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().joint_feeds(), 1);
    assert_eq!(fixture.reduced(), [2]);
    assert_eq!(coordinator.registry().published_revision(), revision + 1);
    assert_eq!(coordinator.reference_h3_audit_state(), (1, false));
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test()[..2],
        [0, 0]
    );
    assert_eq!(fixture.native.rows.len(), 1);
    assert!(fixture.native.reads.get().0 > 0 && fixture.native.reads.get().1 > 0);
    assert!(
        coordinator
            .joint_capture()
            .model()
            .project()
            .objects
            .iter()
            .any(|object| object.lifetime == Lifetime::Live)
    );
}

#[test]
fn joint_machine_begin_slices_and_h0_pending_do_not_repoll() {
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let before_b = fixture.reduced_for(1);
    {
        let mut held = fixture.scene.real.h0.0.borrow_mut();
        let (base, epoch, global) = held.io.scan_input(0);
        held.io
            .scan_inputs
            .insert(0, (base + 0x20_000, epoch + 1, global));
        held.io.script.fail_file = Some(0);
    }
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.scene.push(std::process::id(), 1, "C_SignInit", 4);
    for _ in 0..128 {
        fixture.service(1).unwrap();
        if fixture.scene.real.h0.0.borrow().capture.work.awaiting.len() == 1
            && fixture.machine.retained_h0_for_test().is_some()
        {
            break;
        }
    }
    assert_eq!(fixture.scene.real.h0.0.borrow().capture.work.awaiting.len(), 1);
    let raw = fixture.machine.retained_raw_for_test().unwrap();
    assert_eq!(
        raw.pending_h0_records(),
        0,
        "the first real H0 report already acknowledged its ordinary bytes"
    );
    let identity = raw.h0_identity();
    let (outcomes, current) = fixture.machine.retained_h0_for_test().unwrap();
    let ready = outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            TickOutcome::Call(call) => {
                Some((call.token().unwrap(), call.collected_origin().unwrap()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        ready.len(),
        1,
        "B is genuinely ready while H0 still owns pending A"
    );
    assert!(
        current
            .iter()
            .any(|receipt| receipt.endpoint().file_slot == 1)
    );
    let original_boundary = fixture.scene.drain.consumption_cut().unwrap();
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    for _ in 0..3 {
        fixture.service(4).unwrap();
        assert!(
            fixture
                .machine
                .retained_raw_for_test()
                .unwrap()
                .h0_identity()
                == identity
        );
        assert!(original_boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        assert_eq!(fixture.scene.drain.source_mut().remaining(), 1);
        let (outcomes, _) = fixture.machine.retained_h0_for_test().unwrap();
        assert_eq!(
            outcomes
                .iter()
                .filter_map(|outcome| match outcome {
                    TickOutcome::Call(call) =>
                        Some((call.token().unwrap(), call.collected_origin().unwrap())),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            ready
        );
    }
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = None;
    fixture.published();
    assert_eq!(
        fixture.scene.drain.source_mut().remaining(),
        1,
        "completing the original frame must return before reading the next one"
    );
    assert_eq!(
        fixture.reduced_for(1) - before_b,
        1,
        "the retained ready B original reduces once"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
}

/// Only fixture observations: the original Raw, Capture, reports and all
/// authority stay in their existing owners. Opaque identities use equality.
struct PendingQCustody {
    raw: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    boundary: crate::events::EventsConsumptionCut,
    capture: u64,
    pending: Vec<(
        u64,
        crate::semantics_objects::journal::joint_driver::CollectedCallOrigin,
    )>,
    ready: Vec<(
        u64,
        crate::semantics_objects::journal::joint_driver::CollectedCallOrigin,
    )>,
    current_files: Vec<u32>,
    roles: [usize; 5],
    frontier: crate::semantics_objects::journal::ConsumptionOrdinal,
    claims: (
        usize,
        Vec<(u64, crate::semantics_objects::journal::JournalDomainProof)>,
    ),
    model: crate::semantics_objects::ObjectProjection,
    h3: (usize, bool),
    acked: u64,
    revision: u64,
    charged: usize,
    resolutions: usize,
    unobserved: u64,
}

impl PendingQCustody {
    fn observe(fixture: &MachineScene) -> Self {
        let coordinator = &fixture.scene.real.scene.coordinator;
        let held = fixture.scene.real.h0.0.borrow();
        let (ready, current_files) = fixture
            .machine
            .retained_h0_for_test()
            .map(|(outcomes, current)| {
                (
                    outcomes
                        .iter()
                        .filter_map(|outcome| match outcome {
                            TickOutcome::Call(call) => {
                                Some((call.token().unwrap(), call.collected_origin().unwrap()))
                            }
                            _ => None,
                        })
                        .collect(),
                    current
                        .iter()
                        .map(|receipt| receipt.endpoint().file_slot)
                        .collect(),
                )
            })
            .unwrap_or_default();
        Self {
            raw: fixture
                .machine
                .retained_raw_for_test()
                .unwrap()
                .h0_identity(),
            boundary: fixture.scene.drain.consumption_cut().unwrap(),
            capture: held.capture.identity,
            pending: held
                .capture
                .work.awaiting
                .iter()
                .map(|(position, waiting)| (*position, waiting.collected_origin.unwrap()))
                .collect(),
            ready,
            current_files,
            roles: coordinator.joint_capture().ledger().roles_for_test(),
            frontier: coordinator.joint_capture().adapter().consumed_frontier(),
            claims: coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            model: coordinator.joint_capture().model().project(),
            h3: coordinator.reference_h3_audit_state(),
            acked: coordinator.reference_h3_acknowledged_below(),
            revision: coordinator.registry().published_revision(),
            charged: coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes,
            resolutions: fixture.native.pending_q_resolutions,
            unobserved: held
                .capture
                .router
                .unknown_counts()
                .get(&crate::discovery::instances::UnknownReason::Unobserved)
                .copied()
                .unwrap_or(0),
        }
    }

    fn assert_unchanged(&self, fixture: &MachineScene) {
        let after = Self::observe(fixture);
        assert!(after.raw == self.raw);
        assert!(after.boundary.same_boundary(&self.boundary));
        assert_eq!(after.capture, self.capture);
        assert!(after.pending == self.pending);
        assert!(after.ready == self.ready);
        assert_eq!(after.current_files, self.current_files);
        assert_eq!(after.roles, self.roles);
        assert!(after.frontier == self.frontier);
        assert!(after.claims == self.claims);
        assert!(
            after.model == self.model,
            "the retained model changed on refusal"
        );
        assert_eq!(after.h3, self.h3);
        assert_eq!(after.acked, self.acked);
        assert_eq!(after.revision, self.revision);
        assert_eq!(after.charged, self.charged);
        assert_eq!(after.resolutions, self.resolutions);
        assert_eq!(after.unobserved, self.unobserved);
        assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
    }
}
