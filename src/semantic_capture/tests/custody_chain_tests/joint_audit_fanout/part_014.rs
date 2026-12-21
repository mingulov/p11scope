
fn finish_machine_future_consumer(
    fixture: &mut MachineScene,
    begin_a: [u8; 224],
    end_a: [u8; 632],
    before: &[u64],
) {
    let native_a = (u64::from(std::process::id()), 3);
    let audit = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_audit_state();
    fixture.published();
    assert_eq!(fixture.reduced(), before);
    {
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.reference_h3_audit_state(), audit);
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .retained_start_bytes_for_test(native_a),
            Some(begin_a)
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .0,
            1
        );
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        assert_eq!((roles[0], roles[1], roles[3]), (0, 2, 1));
    }
    fixture.scene.drain.source_mut().push_record(end_a.to_vec());
    fixture.published();
    assert_eq!(
        fixture.reduced(),
        before.iter().map(|count| count + 1).collect::<Vec<_>>()
    );
    {
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.reference_h3_audit_state(), (audit.0 + 1, false));
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .0,
            0
        );
        assert!(
            coordinator
                .joint_capture()
                .adapter()
                .retained_start_bytes_for_test(native_a)
                .is_none()
        );
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        assert_eq!((roles[0], roles[1], roles[3]), (0, 0, 0));
        let ids = coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| {
                assert_eq!(record.api_returns, Some(2));
                let s1 = record.semantics.as_ref().unwrap();
                assert_eq!((s1.calls(), s1.started(), s1.completed()), (2, 1, 0));
                record.id
            })
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), 2);
        assert_live_sign_associations(coordinator.registry(), &ids);
    }
    // Complete both actual operations, so their association leases have an
    // original terminal rather than being mistaken for leaked H8/H9 custody.
    fixture.scene.push(std::process::id(), 0, "C_SignFinal", 5);
    fixture.scene.push(std::process::id(), 1, "C_SignFinal", 6);
    fixture.published();
    assert_eq!(
        fixture.reduced(),
        before.iter().map(|count| count + 2).collect::<Vec<_>>()
    );
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.reference_h3_audit_state(), (audit.0 + 2, false));
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test(),
        [0; 5]
    );
    assert!(coordinator.registry().keyuse_for_test().open().is_empty());
    for record in coordinator.registry().instance_semantic_edges() {
        assert_eq!(record.api_returns, Some(3));
        let s1 = record.semantics.as_ref().unwrap();
        assert_eq!((s1.calls(), s1.started(), s1.completed()), (3, 1, 1));
        assert!(s1.active_summary().is_empty());
    }
    let terminal = (
        coordinator.registry().published_revision(),
        coordinator.reference_h3_audit_state(),
        coordinator.joint_capture().ledger().roles_for_test(),
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        fixture.reduced(),
        coordinator.joint_capture().model().project(),
    );
    for _ in 0..3 {
        fixture.service(1).unwrap();
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().published_revision(), terminal.0);
        assert_eq!(coordinator.reference_h3_audit_state(), terminal.1);
        assert_eq!(
            coordinator.joint_capture().ledger().roles_for_test(),
            terminal.2
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            terminal.3
        );
        assert_eq!(fixture.reduced(), terminal.4);
        assert_eq!(coordinator.joint_capture().model().project(), terminal.5);
    }
}

#[test]
fn joint_machine_real_future_consumer_keeps_original_until_q2_end() {
    use crate::inventory_semantics::JointServiceProgress;
    let (mut fixture, begin_a, end_a, before) = machine_with_first_future_consumer();
    let original = fixture.machine.retained_original_for_test().unwrap();
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .seal_stage_diagnosis();
    let rows = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    let (polls, progress) =
        drive_machine_seal_polls(&mut fixture, rows, 1, "first Future advance", |fixture| {
            fixture.machine.retained_consumer_progress_for_test() == Some((1, 1, 1))
        });
    assert_eq!(
        polls, 1,
        "one 64-unit credit decides the small scene's seal in one poll"
    );
    assert_eq!(
        fixture.machine.retained_consumer_progress_for_test(),
        Some((1, 1, 1)),
        "one original consumer really became Future while the other remains Pending"
    );
    assert!(fixture.machine.retained_original_for_test().unwrap() == original);
    assert_eq!(progress, Ok(JointServiceProgress::Pending));
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert!(audit_no_progress_gaps(&fixture).is_empty());
    finish_machine_future_consumer(&mut fixture, begin_a, end_a, &before);
}

#[test]
fn joint_machine_real_future_consumer_progress_resets_running_stall_bound() {
    use crate::inventory_semantics::JointServiceProgress;
    let (mut fixture, begin_a, end_a, before) = machine_with_first_future_consumer();
    let original = fixture.machine.retained_original_for_test().unwrap();
    // No sleep and no posed poll: only the existing clock seam is old. The
    // real next poll must prove consumer advancement before checking the guard.
    fixture.machine.set_finish_no_progress_since_for_test(Some(
        Instant::now() - (Duration::from_secs(6) + Duration::from_millis(100)),
    ));
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .seal_stage_diagnosis();
    let rows = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    let (polls, progress) = drive_machine_seal_polls(
        &mut fixture,
        rows,
        1,
        "stall-reset Future advance",
        |fixture| fixture.machine.retained_consumer_progress_for_test() == Some((1, 1, 1)),
    );
    assert_eq!(
        polls, 1,
        "one 64-unit credit decides the small scene's seal in one poll"
    );
    assert_eq!(
        fixture.machine.retained_consumer_progress_for_test(),
        Some((1, 1, 1)),
        "the real original advanced Pending -> Future; the second original is still Pending"
    );
    assert!(fixture.machine.retained_original_for_test().unwrap() == original);
    assert_eq!(
        progress,
        Ok(JointServiceProgress::Pending),
        "genuine consumer advancement must reset the running audit's old stall clock"
    );
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert!(audit_no_progress_gaps(&fixture).is_empty());
    finish_machine_future_consumer(&mut fixture, begin_a, end_a, &before);
}

#[test]
fn joint_machine_pending_a_allows_q2_real_end() {
    for reverse in [false, true] {
        for idle_demand in [false, true] {
            let mut fixture = MachineScene::new(2);
            fixture.prime(2);
            let before = fixture.reduced();
            let (a, b) = if reverse { (1, 0) } else { (0, 1) };
            let (a_sequence, b_sequence) = if reverse { (4, 3) } else { (3, 4) };
            let (begin_a, end_a) =
                fixture
                    .scene
                    .encoded(std::process::id(), a, "C_SignInit", a_sequence);
            let (begin_b, end_b) =
                fixture
                    .scene
                    .encoded(std::process::id(), b, "C_SignInit", b_sequence);
            let begins = if reverse {
                [begin_b, begin_a]
            } else {
                [begin_a, begin_b]
            };
            for bytes in begins
                .into_iter()
                .map(|bytes| bytes.to_vec())
                .chain([end_b.to_vec()])
            {
                fixture.scene.drain.source_mut().push_record(bytes);
            }
            fixture.published();
            assert_eq!(
                fixture.reduced(),
                before,
                "q1 cannot replay through the missing original END(A)"
            );
            // Native invocation identity is the BEGIN header's thread,
            // independently from the ordinary payload's pid_tgid word.
            let native_a = (u64::from(std::process::id()), a_sequence);
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .retained_start_bytes_for_test(native_a),
                Some(begin_a),
                "q1 publication keeps the exact physical START for q2's END"
            );
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .ledger()
                    .roles_for_test()[1]
                    > 0
            );
            let coordinator = &fixture.scene.real.scene.coordinator;
            let claims = coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test();
            let roles = coordinator.joint_capture().ledger().roles_for_test();
            let h3 = coordinator.reference_h3_audit_state();
            let revision = coordinator.registry().published_revision();
            assert_eq!(claims.0, 1);
            assert_eq!((roles[0], roles[1], roles[3]), (0, 2, 1));
            for _ in 0..3 {
                fixture.service(1).unwrap();
                let coordinator = &fixture.scene.real.scene.coordinator;
                assert_eq!(
                    coordinator
                        .joint_capture()
                        .adapter()
                        .invocation_claims_for_test(),
                    claims
                );
                assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
                assert_eq!(coordinator.reference_h3_audit_state(), h3);
                assert_eq!(coordinator.registry().published_revision(), revision);
            }
            if idle_demand {
                use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
                fixture.machine.begin_commit(true).unwrap();
                let mut completed = false;
                let mut retained_claim_requires_ingestion = false;
                for _ in 0..128 {
                    if fixture.machine.diagnostic_snapshot_for_test().0 == "Ingesting" {
                        let raw = fixture.machine.retained_raw_for_test().unwrap();
                        assert_eq!(
                            raw.can_dispose_empty(
                                fixture
                                    .scene
                                    .real
                                    .scene
                                    .coordinator
                                    .joint_capture()
                                    .adapter(),
                                &fixture.scene.producers,
                            ),
                            Ok(false),
                            "the original COMPLETE/claim must keep this empty quantum ingested"
                        );
                        retained_claim_requires_ingestion = true;
                    }
                    if matches!(
                        fixture.poll_commit(1).unwrap(),
                        JointCommitProgress::Published(_)
                    ) {
                        completed = true;
                        break;
                    }
                }
                assert!(
                    completed,
                    "the genuine retained grant services this idle demand without disposing the unmatched COMPLETE"
                );
                assert!(retained_claim_requires_ingestion);
                assert_eq!(fixture.reduced(), before);
                let coordinator = &fixture.scene.real.scene.coordinator;
                assert_eq!(
                    coordinator
                        .joint_capture()
                        .adapter()
                        .invocation_claims_for_test(),
                    claims
                );
                assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
                assert_eq!(coordinator.registry().published_revision(), revision + 1);
                assert_eq!(coordinator.reference_h3_audit_state(), (h3.0 + 1, false));
                assert_eq!(
                    coordinator
                        .joint_capture()
                        .adapter()
                        .retained_start_bytes_for_test(native_a),
                    Some(begin_a)
                );
            }
            fixture.scene.drain.source_mut().push_record(end_a.to_vec());
            fixture.published();
            assert_eq!(
                fixture.reduced(),
                before.iter().map(|count| count + 1).collect::<Vec<_>>()
            );
            let coordinator = &fixture.scene.real.scene.coordinator;
            assert_eq!(
                coordinator
                    .joint_capture()
                    .adapter()
                    .invocation_claims_for_test()
                    .0,
                0
            );
            let roles = coordinator.joint_capture().ledger().roles_for_test();
            assert_eq!((roles[0], roles[1], roles[3]), (0, 0, 0));
            assert!(
                coordinator
                    .joint_capture()
                    .adapter()
                    .retained_start_bytes_for_test(native_a)
                    .is_none()
            );
        }
    }
}

#[test]
fn joint_machine_negative_dispositions_are_finite() {
    for malformed in [false, true] {
        let mut fixture = MachineScene::new(1);
        let revision = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        if malformed {
            fixture.scene.drain.source_mut().push_record(vec![0; 17]);
        }
        let boundary = fixture.scene.drain.consumption_cut().unwrap();
        fixture.service(0).unwrap();
        assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .published_revision(),
            revision
        );
        assert!(fixture.native.preparations.is_empty());
        fixture.machine.begin_commit(false).unwrap();
        let mut published = None;
        for _ in 0..128 {
            if let crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(
                receipt,
            ) = fixture.poll_commit(1).unwrap()
            {
                published = Some(receipt);
                break;
            }
        }
        let published =
            published.expect("the exact original negative publication acknowledges its requester");
        assert_eq!(published.registry_published, revision + 1);
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(coordinator.registry().published_revision(), revision + 1);
        assert_eq!(coordinator.registry().joint_feeds(), 0);
        assert!(fixture.native.rows.is_empty());
        assert!(
            coordinator
                .joint_capture()
                .model()
                .project()
                .objects
                .is_empty()
        );
        assert_eq!(
            coordinator.joint_capture().ledger().roles_for_test()[..4],
            [0, 0, 0, 0]
        );
        let completed = coordinator.registry().published_revision();
        let model = coordinator.joint_capture().model().project();
        let claims = coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        let h3 = coordinator.reference_h3_audit_state();
        let frontier = coordinator.joint_capture().adapter().consumed_frontier();
        let lost_through = coordinator
            .joint_capture()
            .adapter()
            .consumed_through_for_test();
        let charged = coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes;
        assert!(!coordinator.publication_pending());
        let boundary = fixture.scene.drain.consumption_cut().unwrap();
        let cut = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .resolve_birth_cut(&boundary, &fixture.scene.producers);
        if malformed {
            // The completed malformed prefix was disclosed and published
            // as its own negative; the linked lane then re-syncs above a
            // fence over that window instead of refusing every later
            // quantum. The disclosure stays published, unhealed.
            let disclosed: Vec<(String, String)> = fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .map(|gap| (gap.subject.clone(), gap.reason.clone()))
                .collect();
            assert!(
                disclosed.contains(&(
                    "semantic receipt refused".to_string(),
                    "partition".to_string()
                )),
                "the malformed negative stays disclosed: {disclosed:?}"
            );
            assert!(
                cut.is_ok(),
                "the linked lane re-syncs after the disclosed malformed prefix: {:?}",
                cut.err()
            );
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .voids_through_for_test(frontier),
                "the malformed window is voided"
            );
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .voided_through_for_test(),
                lost_through,
                "the fence is exactly the consumed history, never above it"
            );
            assert_eq!(
                fixture.service(1).unwrap(),
                crate::inventory_semantics::JointServiceProgress::Pending
            );
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .any(|gap| gap.subject == "semantic receipt refused"
                        && gap.reason == "partition"),
                "a new demand cannot erase the original disclosure"
            );
            assert!(
                fixture.machine.retained_raw_for_test().is_some(),
                "the re-synced idle read keeps its actual paid allocation"
            );
            // The pre-re-sync check that charged bytes stay unchanged no
            // longer holds: like the healthy branch, the re-synced idle
            // read holds its paid allocation. Every shared check below
            // still applies.
            let _ = charged;
        } else {
            assert!(cut.is_ok());
            assert_eq!(
                fixture.service(1).unwrap(),
                crate::inventory_semantics::JointServiceProgress::Pending
            );
            assert!(
                fixture.machine.retained_raw_for_test().is_some(),
                "a healthy idle read keeps its actual paid allocation"
            );
        }
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        assert_eq!(
            coordinator.registry().published_revision(),
            completed,
            "an idle slice cannot spin through repeated empty publications"
        );
        assert_eq!(coordinator.joint_capture().model().project(), model);
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
        assert_eq!(coordinator.reference_h3_audit_state(), h3);
        assert!(coordinator.joint_capture().adapter().consumed_frontier() == frontier);
        assert!(!coordinator.publication_pending());
    }
}

/// Post-re-sync publication on a journal-linked lane: a malformed
/// first quantum is disposed unlocalized (its named gap published),
/// the next collect re-syncs above a fence on exactly the consumed
/// history, and the follow-up call still publishes its S1 edge. The
/// machine never parks in a disposition. (A break taken through
/// ingest after a grant first ends Joint for every existing key; see
/// `joint_machine_linked_break_ends_joint_and_keeps_s1`.)
#[test]
fn joint_machine_linked_resync_followup_publishes() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    let mut fixture = MachineScene::new(1);
    assert!(fixture.scene.producers.journal_linked());
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.machine.begin_commit(false).unwrap();
    let mut published = false;
    for _ in 0..128 {
        if let JointCommitProgress::Published(_) = fixture.poll_commit(1).unwrap() {
            published = true;
            break;
        }
    }
    assert!(published, "the malformed negative publishes");
    let lost_through = {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            adapter.invalidated_for_test(),
            "the unlocalized disposal invalidates the stream"
        );
        adapter.consumed_through_for_test()
    };
    let api_returns = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum()
    };
    let before = api_returns(&fixture);
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("linked-resync-followup", None);
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()),
            "the follow-up collect re-syncs the broken linked stream"
        );
        assert_eq!(
            adapter.voided_through_for_test(),
            lost_through,
            "the fence is exactly the consumed history, never above it"
        );
        assert!(
            adapter.consumed_through_for_test() > lost_through,
            "the follow-up history lies above the fence"
        );
    }
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision()
            > revision,
        "the next quantum publishes"
    );
    assert_eq!(
        api_returns(&fixture),
        before + 1,
        "the re-synced follow-up joins its one S1 call"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    let disclosed: Vec<(String, String)> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert!(
        disclosed.contains(&(
            "semantic receipt refused".to_string(),
            "partition".to_string()
        )),
        "the lost window stays disclosed: {disclosed:?}"
    );
}

/// Post-re-sync publication completes on an unlinked lane: a
/// malformed quantum breaks the stream, the next collect re-syncs on
/// a fresh stream, and the follow-up publication stages its call and
/// completes within its finite work bound, tripping no bound. The
/// break quantum's own handed-out positions ride invalidation
/// outcomes, so no H0 position is left unstaged to wedge the seal.
#[test]
fn joint_machine_unlinked_resync_followup_publishes() {
    let mut fixture = MachineScene::unlinked(1);
    assert!(
        !fixture.scene.producers.journal_linked(),
        "only an unlinked lane re-syncs after a break"
    );
    fixture.prime_unlinked();
    // Pre-break H3/H0 baselines for the mechanism pin below: the
    // break quantum must mint new positions and move staged_max.
    let (staged_before, h0_before) = {
        let h3_before = fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_last_disposition()
            .expect("the prime leg finalizes H3 evidence");
        let staged_before = match &h3_before {
            H3DispositionEvidence::Clean { staged_max, .. } => *staged_max,
            other => panic!("the prime leg stages clean H3, not {other:?}"),
        };
        let held = fixture.scene.real.h0.0.borrow();
        let h0_before = held
            .capture
            .pending_h3_watermark()
            .expect("the lane still mints after the prime")
            .0;
        (staged_before, h0_before)
    };
    // Break the stream exactly like the linked negative twin.
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.published_labeled("resync-break", None);
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            adapter.stream_broken_for_test() || adapter.invalidated_for_test(),
            "the malformed quantum breaks the stream before the re-sync"
        );
    }
    // Mechanism pin: the break quantum's minted positions ride
    // invalidation outcomes that the finalizer counts into the
    // monotone staged_max, so the break's own H3 already covers
    // its watermark (h0_below - 1) before the follow-up stages
    // anything further. A mutant that excludes invalidation
    // positions from staged_max leaves staged_max at the prime's
    // value and fails here, even though the follow-up's later
    // position would still cover the seal gate.
    {
        let h3_last = fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_last_disposition()
            .expect("the break leg finalizes H3 evidence");
        let held = fixture.scene.real.h0.0.borrow();
        let (h0_below, awaiting, _) = held
            .capture
            .pending_h3_watermark()
            .expect("the lane still mints after the break");
        assert!(
            h0_below > h0_before,
            "the break quantum mints new H0 positions: {h0_before} -> {h0_below}"
        );
        assert_eq!(
            awaiting, None,
            "immediate routing leaves nothing awaiting at the break"
        );
        match &h3_last {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                assert_eq!(
                    *pending_floor, None,
                    "no pending floor below the break watermark: {h3_last:?}"
                );
                assert!(
                    *staged_max >= h0_below.saturating_sub(1),
                    "the break's invalidation positions are counted into staged_max: \
                     {h3_last:?} covers h0_below={h0_below}"
                );
                assert!(
                    *staged_max > staged_before,
                    "the break moves staged_max past the prime: \
                     {staged_before} -> {staged_max} (h0_below={h0_below})"
                );
            }
            other => panic!(
                "the break leg stages clean H3 covering its watermark, not {other:?} \
                 (h0_below={h0_below})"
            ),
        }
    }
    let api_returns = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum()
    };
    let before = api_returns(&fixture);
    // Healthy follow-up on the re-synced stream.
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("resync-followup", None);
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()),
            "the follow-up collect re-syncs the broken unlinked stream"
        );
    }
    assert_eq!(
        api_returns(&fixture),
        before + 1,
        "the re-synced follow-up joins its one call"
    );
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert!(audit_no_progress_gaps(&fixture).is_empty());
    assert!(no_progress_gaps(&fixture).is_empty());
}
