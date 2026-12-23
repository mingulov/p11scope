
/// A mid-call call straddling an unlinked break still completes:
/// the BEGIN-only quantum publishes, the malformed quantum breaks
/// the stream (voiding the retained START), the next collect
/// re-syncs, and the real END publishes on the fresh stream,
/// shedding its call into the counted unrouted-calls gap instead
/// of joining it, tripping no bound.
#[test]
fn joint_machine_unlinked_midcall_break_end_publishes() {
    let mut fixture = MachineScene::unlinked(1);
    assert!(
        !fixture.scene.producers.journal_linked(),
        "only an unlinked lane re-syncs after a break"
    );
    fixture.prime_unlinked();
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
    let (begin_a, end_a) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_SignInit", 3);
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(begin_a.to_vec());
    fixture.published_labeled("midcall-q1", None);
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    fixture.published_labeled("midcall-break", None);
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
    fixture.scene.drain.source_mut().push_record(end_a.to_vec());
    fixture.published_labeled("midcall-q2", None);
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
            "the END collect re-syncs the broken unlinked stream"
        );
    }
    // Disposition pin: the END joins S1 even though the break voided
    // the retained START joint-side. A bounded S1-side loss no longer
    // raises the shared fault, so S1 routes the intact END against a
    // fresh observation at the unchanged era (S1Only history — the
    // joint still refuses the unmatched END, pinned by the barrier
    // and void legs below). api_returns advances by exactly the END.
    assert_eq!(
        api_returns(&fixture),
        before + 1,
        "the END joins S1Only across the void + re-sync"
    );
    {
        let gaps: Vec<(String, String)> = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .settled_gaps_for_test()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        assert!(
            !gaps
                .iter()
                .any(|(subject, _)| subject == "semantic calls unrouted"),
            "nothing sheds at S1, so no unrouted-calls gap: {gaps:?}"
        );
        assert!(
            gaps.iter().any(|(subject, reason)| {
                subject == "semantic receipt refused" && reason == "partition"
            }),
            "the joint-side refusal of the unmatched END is counted, not silent: {gaps:?}"
        );
    }
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert!(audit_no_progress_gaps(&fixture).is_empty());
    assert!(no_progress_gaps(&fixture).is_empty());
    // No-barrier legs. The joined END left no loss barrier: H3 is
    // Clean (nothing shed at S1, so no seal has anything to
    // acknowledge). The follow-up frames must publish clean with no
    // void, minting must advance, and H3 must stay Clean. The
    // follow-up calls join S1 history as usual.
    let clean_max = match fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_last_disposition()
    {
        Some(H3DispositionEvidence::Clean {
            staged_max,
            pending_floor: None,
        }) => staged_max,
        other => panic!("the joined END leaves H3 Clean, not {other:?}"),
    };
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0,
        "the q2 publication has no H3 loss to acknowledge"
    );
    let before_followup = api_returns(&fixture);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.reach_phase("Audited");
    let followup_below = fixture
        .scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .pending_h3_watermark()
        .expect("the lane still mints at the follow-up audit")
        .0;
    assert!(
        followup_below > clean_max,
        "minting advances past the q2 H3 cover"
    );
    // Controller KEYROWS-CHURN ruling (round 3): the old no-gap
    // expectation encoded the spurious void-straddle taint masking the
    // void-refused key. With void-wipe expected-absence the seal
    // honestly reports it as DomainTainted; the honest report wins
    // (never hide a refused key).
    assert_eq!(
        fixture
            .machine
            .diagnostic_audit_for_test()
            .map(|(gap, h3, bound, floor, _)| (gap, h3, bound, floor)),
        Some((
            Some(crate::semantics_objects::journal::JournalGap::DomainTainted),
            "Clean",
            Some(clean_max + 1),
            None
        )),
        "the follow-up audit reports the void-refused key as DomainTainted"
    );
    fixture.published_labeled("midcall-followup-clean1", None);
    assert_eq!(
        api_returns(&fixture),
        before_followup + 1,
        "the follow-up call joins S1 history"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0,
        "with no void, nothing is acknowledged"
    );
    let before_clean = api_returns(&fixture);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 5);
    fixture.published_labeled("midcall-followup-clean", None);
    let clean_below = fixture
        .scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .pending_h3_watermark()
        .expect("the lane still mints after the clean follow-up")
        .0;
    match fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_last_disposition()
    {
        Some(H3DispositionEvidence::Clean {
            staged_max,
            pending_floor: None,
        }) => assert!(
            staged_max >= clean_below - 1,
            "clean H3 covers the second follow-up: staged_max={staged_max} h0_below={clean_below}"
        ),
        other => panic!("H3 returns to Clean after the acknowledged void, not {other:?}"),
    }
    assert_eq!(api_returns(&fixture), before_clean + 1);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0,
        "a clean frame voids nothing further"
    );
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert!(audit_no_progress_gaps(&fixture).is_empty());
}

#[test]
fn joint_machine_births_phase_rearms_queued_reseed_images() {
    // M3: the Births phase drains the coordinator's reseed queue and
    // sends each queued image for re-arm on the lane, so the image's
    // next continued observation offers one more birth at/above the
    // fence. Without the re-arm call the queue still drains but no
    // rebirth follows. The fixture lane is a shell (no live capture
    // exists in unit tests), so the twin asserts the machine-to-lane
    // wiring log; the router re-arm itself is pinned at the router.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    assert!(
        fixture
            .scene
            .real
            .lane
            .reseed_rearm_calls_for_test()
            .is_empty(),
        "precondition: the prime drains an empty queue"
    );
    let image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 0xC0FF_EE71_C0FF_EE72,
        exec_id: 0x1ACE_9EED_1ACE_9EEF,
    };
    // Queue the image and publish: the Births phase drains the queue
    // and sends the image for re-arm on the lane.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .queue_joint_reseed_for_test(image);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.published_labeled("reseed-rearm", None);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .drain_joint_reseed_queue()
            .is_empty(),
        "the Births phase drains the reseed queue"
    );
    assert_eq!(
        fixture.scene.real.lane.reseed_rearm_calls_for_test(),
        &[image],
        "the Births phase sends each queued image for re-arm"
    );
}

/// A running original left in AwaitH0 by one route-waiting call (file 0's
/// scans fail), followed by the same pass's actual binder refresh (the
/// `apply` step between hooks) before any further hook tick. With
/// `resolve_waiter` the refresh scans file 0 successfully and resolves the
/// waiter into the lane stash; otherwise file 0 keeps failing and file 1's
/// provider reload mints a positioned InstancesRetired into the stash above
/// the waiter. Returns the scene and the waiter's H0 position.
fn pass_refresh_before_finish(linked: bool, resolve_waiter: bool) -> (MachineScene, u64) {
    let mut fixture = if linked {
        MachineScene::new(2)
    } else {
        MachineScene::unlinked(2)
    };
    if linked {
        fixture.prime(2);
    } else {
        fixture.prime_unlinked();
    }
    {
        let mut held = fixture.scene.real.h0.0.borrow_mut();
        let (base, epoch, global) = held.io.scan_input(0);
        held.io
            .scan_inputs
            .insert(0, (base + 0x20_000, epoch + 1, global));
        held.io.script.fail_file = Some(0);
    }
    for (file, sequence) in [(0, 3), (1, 4)] {
        fixture
            .scene
            .push(std::process::id(), file, "C_SignInit", sequence);
    }
    for _ in 0..128 {
        fixture.service(1).unwrap();
        if fixture.scene.real.h0.0.borrow().capture.work.awaiting.len() == 1
            && fixture.machine.retained_h0_for_test().is_some()
        {
            break;
        }
    }
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "AwaitH0");
    assert!(
        fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_waiting()
    );
    let waiter = {
        let held = fixture.scene.real.h0.0.borrow();
        assert!(held.stash.min_outcome_position().is_none());
        let waiting = held.capture.work.awaiting.keys().copied().collect::<Vec<_>>();
        assert_eq!(waiting.len(), 1, "one genuine route-waiting call");
        waiting[0]
    };
    {
        let mut held = fixture.scene.real.h0.0.borrow_mut();
        if resolve_waiter {
            held.io.script.fail_file = None;
        } else {
            let (base, epoch, global) = held.io.scan_input(1);
            held.io
                .scan_inputs
                .insert(1, (base + 0x20_000, epoch + 1, global));
        }
    }
    let real = &mut fixture.scene.real;
    crate::inventory_semantics::bind_semantic_callers_inner(
        &mut real.scene.coordinator,
        &mut real.lane,
        None,
    );
    (fixture, waiter)
}

/// The reviewed stop-path wedge candidate, driven through the real machine
/// Finish: a refresh-minted positioned invalidation sits in the lane stash
/// above a still-waiting call when Finish starts, and the at-Q resolution
/// restamps the watermark above it without merging the stash. The waiter
/// expires at Q into a counted unrouted shed, so the finalizer's H3 is
/// StagedLoss at the waiter (the stash floor is never read) and the audit
/// voids it as H3Loss instead of pending on the stash floor. The void
/// acknowledges past the stashed invalidation, the final at-Q collection
/// merges the stash, and the finish publishes clean without any bound trip.
#[test]
fn joint_machine_finish_after_pass_refresh_invalidation_publishes() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::semantics_objects::journal::JournalGap;
    for linked in [true, false] {
        let (mut fixture, waiter) = pass_refresh_before_finish(linked, false);
        let stashed = {
            let mut held = fixture.scene.real.h0.0.borrow_mut();
            assert_eq!(
                held.capture.work.awaiting.keys().copied().collect::<Vec<_>>(),
                [waiter],
                "the refresh leaves the call waiting (linked={linked})"
            );
            let outcomes = held.stash.take_outcomes();
            let stashed = match outcomes.as_slice() {
                [TickOutcome::Invalidation(loss)] => {
                    assert!(matches!(
                        loss.scope(),
                        InvalidationScope::InstancesRetired { file_slot: 1, .. }
                    ));
                    loss.position().expect("a positioned refresh invalidation")
                }
                other => panic!("one stashed InstancesRetired, not {other:?}"),
            };
            assert_eq!(held.stash.push_all(Vec::new(), outcomes), 0);
            assert!(stashed > waiter);
            assert_eq!(
                held.capture.pending_h3_watermark().map(|bounds| bounds.0),
                Some(stashed + 1)
            );
            stashed
        };
        fixture.enable_finish_fixture(Vec::new());
        fixture.begin_finish().unwrap();
        let mut first_audit = None;
        let mut published = false;
        for _ in 0..512 {
            if first_audit.is_none()
                && fixture.machine.diagnostic_snapshot_for_test().0 == "Audited"
            {
                first_audit = fixture.machine.diagnostic_audit_for_test();
                assert_eq!(
                    fixture
                        .scene
                        .real
                        .h0
                        .0
                        .borrow()
                        .stash
                        .min_outcome_position(),
                    Some(stashed),
                    "the at-Q resolution leaves the stash unmerged"
                );
            }
            match fixture.poll_finish(1) {
                Ok(JointCommitProgress::Pending) => {}
                Ok(JointCommitProgress::Published(_)) => {
                    published = true;
                    break;
                }
                Err(reason) => panic!("the finish must not refuse (linked={linked}): {reason:?}"),
            }
        }
        assert!(published, "the finish publishes within its bound");
        assert_eq!(
            first_audit.map(|(gap, h3, bound, floor, _)| (gap, h3, bound, floor)),
            Some((Some(JournalGap::H3Loss), "StagedLoss", Some(waiter), None)),
            "the expired waiter is a loss barrier, never a pending stash floor"
        );
        assert_eq!(fixture.native.pending_q_resolutions, 1);
        // Settle: accumulated sheds disclose before the row assertions.
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .stage_settled_aggregates();
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .publish();
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert!(fixture.scene.real.lane.is_finished());
        assert!(
            coordinator.reference_h3_acknowledged_below() > stashed,
            "the H3 loss void acknowledges past the stashed invalidation"
        );
        match coordinator.reference_h3_last_disposition() {
            Some(H3DispositionEvidence::Clean {
                staged_max,
                pending_floor: None,
            }) => assert!(staged_max >= stashed),
            other => panic!("the final frame stages the stash clean, not {other:?}"),
        }
        assert!(
            fixture
                .scene
                .real
                .h0
                .0
                .borrow()
                .stash
                .min_outcome_position()
                .is_none(),
            "the final at-Q collection merges the stashed invalidation"
        );
        assert!(
            coordinator
                .registry()
                .settled_gaps_for_test()
                .iter()
                .any(|gap| {
                    gap.subject == "semantic calls unrouted"
                        && gap
                            .reason
                            .starts_with("1 calls shed without a route (unobserved=1)")
                }),
            "the expired waiter is a counted shed"
        );
        assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
        assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
        assert!(no_progress_gaps(&fixture).is_empty());
        assert!(audit_no_progress_gaps(&fixture).is_empty());
    }
}

/// The same pass refresh resolves the only route-waiting call into the lane
/// stash before Finish starts, while the original still records that it
/// waited. Nothing of the original waits at Q any more, so there is nothing
/// to expire there: Finish must take the ordinary at-Q tick, which merges
/// the stash, and publish both calls. It must never refuse the empty expiry
/// as a storage fault and lose the final publication. `work` is the per-poll
/// action budget: 1 advances one phase per poll, 1024 matches the production
/// step budget (one poll may traverse the fallthrough and the at-Q tick
/// together).
fn finish_after_pass_refresh_resolution_publishes(linked: bool, work: usize) {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    let (mut fixture, waiter) = pass_refresh_before_finish(linked, true);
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
    {
        let held = fixture.scene.real.h0.0.borrow();
        assert!(
            held.capture.work.awaiting.is_empty(),
            "the refresh resolved the waiter (linked={linked})"
        );
        assert_eq!(held.stash.min_outcome_position(), Some(waiter));
    }
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "AwaitH0");
    assert!(
        fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_waiting(),
        "the original still records its waiter"
    );
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let mut published = false;
    let mut refusals = Vec::new();
    for poll in 0..512 {
        match fixture.poll_finish(work) {
            Ok(JointCommitProgress::Pending) => {}
            Ok(JointCommitProgress::Published(_)) => {
                published = true;
                break;
            }
            Err(reason) => {
                refusals.push((
                    poll,
                    reason,
                    fixture.machine.diagnostic_snapshot_for_test().0,
                ));
                if fixture.machine.finish_disposition_required() {
                    break;
                }
            }
        }
    }
    assert!(
        refusals.is_empty(),
        "linked={linked} work={work}: the finish refused {} times (first {:?}); latched={:?}",
        refusals.len(),
        refusals.first(),
        fixture.machine.disposition_reason()
    );
    assert!(
        published,
        "linked={linked} work={work}: the finish publishes"
    );
    assert_eq!(
        fixture.native.pending_q_resolutions, 0,
        "nothing waits at Q, so nothing expires there"
    );
    assert!(fixture.scene.real.lane.is_finished());
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert_eq!(
        api_returns(&fixture),
        before + 2,
        "the resolved call publishes with the routed one, neither is shed"
    );
    assert!(
        fixture
            .scene
            .real
            .h0
            .0
            .borrow()
            .stash
            .min_outcome_position()
            .is_none(),
        "the at-Q tick merges the stashed resolution"
    );
    let coordinator = &fixture.scene.real.scene.coordinator;
    match coordinator.reference_h3_last_disposition() {
        Some(H3DispositionEvidence::Clean {
            staged_max,
            pending_floor: None,
        }) => assert!(staged_max >= waiter),
        other => panic!("the final frame stages the resolved call clean, not {other:?}"),
    }
    assert!(
        coordinator
            .registry()
            .settled_gaps_for_test()
            .iter()
            .all(|gap| gap.subject != "semantic calls unrouted"),
        "the resolved call is not shed"
    );
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert!(no_progress_gaps(&fixture).is_empty());
    assert!(audit_no_progress_gaps(&fixture).is_empty());
}

#[test]
fn joint_machine_finish_after_pass_refresh_resolution_publishes_linked() {
    // One leg per poll budget: single-action polls plus the
    // production 1024-action step budget.
    for work in [1, 1024] {
        finish_after_pass_refresh_resolution_publishes(true, work);
    }
}

#[test]
fn joint_machine_finish_after_pass_refresh_resolution_publishes_unlinked() {
    // One leg per poll budget: single-action polls plus the
    // production 1024-action step budget.
    for work in [1, 1024] {
        finish_after_pass_refresh_resolution_publishes(false, work);
    }
}

/// A genuine storage refusal at the at-Q expiry still refuses. One call
/// still waits at Q and the semantic pool is one byte short of the expiry's
/// declared bound: Finish reserves nothing, expires nothing, never falls
/// back to the ordinary tick, and latches ProviderStorage after its retry
/// bound with the waiter still waiting.
#[test]
fn joint_machine_finish_at_q_expiry_storage_refusal_still_latches() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::inventory_semantics::JOINT_FINISH_STORAGE_RETRIES;
    for linked in [true, false] {
        let (mut fixture, waiter) = pass_refresh_before_finish(linked, false);
        fixture.enable_finish_fixture(Vec::new());
        fixture.begin_finish().unwrap();
        assert!(
            matches!(fixture.poll_finish(1), Ok(JointCommitProgress::Pending)),
            "the first poll observes Q"
        );
        let bytes = {
            let held = fixture.scene.real.h0.0.borrow();
            held.capture
                .pending_h0_at_q_storage_bytes(
                    fixture.machine.retained_raw_for_test().unwrap(),
                    fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .joint_capture()
                        .adapter(),
                    &fixture.scene.producers,
                    fixture.finish.as_ref().unwrap().observer.discovery_domain(),
                    fixture
                        .machine
                        .retained_finish_q_for_test()
                        .expect("observed Q"),
                )
                .unwrap()
                .expect("one call waits at Q")
        };
        assert!(bytes > 0, "one call waits at Q (linked={linked})");
        let resource = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot();
        let hold = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .reserve_semantic_storage(resource.limit_bytes - resource.charged_bytes - (bytes - 1))
            .unwrap();
        // The next poll may still finish discovery at Q; from the first
        // refusal on, every poll refuses until the retry bound latches.
        let mut refusals = 0u16;
        for _ in 0..usize::from(JOINT_FINISH_STORAGE_RETRIES) + 8 {
            match fixture.poll_finish(1) {
                Ok(JointCommitProgress::Pending) => {
                    assert_eq!(
                        refusals, 0,
                        "a storage refusal is never followed by progress"
                    )
                }
                Ok(JointCommitProgress::Published(_)) => {
                    panic!("a refused expiry never publishes (linked={linked})")
                }
                Err(reason) => {
                    refusals += 1;
                    assert_eq!(
                        reason,
                        SemanticRefusal::ProviderStorage,
                        "refusal {refusals} (linked={linked})"
                    );
                    assert_eq!(
                        fixture.machine.finish_disposition_required(),
                        refusals == JOINT_FINISH_STORAGE_RETRIES,
                        "only the retry bound latches (refusal {refusals})"
                    );
                    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "AwaitH0");
                    if refusals == JOINT_FINISH_STORAGE_RETRIES {
                        break;
                    }
                }
            }
        }
        assert_eq!(refusals, JOINT_FINISH_STORAGE_RETRIES);
        assert_eq!(
            fixture.machine.disposition_reason(),
            Some(SemanticRefusal::ProviderStorage)
        );
        assert_eq!(
            fixture.native.pending_q_resolutions, 0,
            "a refused reservation expires nothing"
        );
        assert_eq!(
            fixture
                .scene
                .real
                .h0
                .0
                .borrow()
                .capture
                .work.awaiting
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [waiter],
            "the waiter is still waiting"
        );
        assert!(!fixture.scene.real.lane.is_finished());
        drop(hold);
    }
}

/// With zero waiters, a stopped Capture or a wrong owner still refuses
/// from the at-Q sizing: the owner and stop checks precede the validated
/// zero count, so an empty expiry never reads as "nothing waits".
#[test]
fn joint_machine_pending_h0_at_q_zero_waiters_stop_and_owner_still_refuse() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
    for linked in [true, false] {
        for leg in ["stopped", "owner"] {
            let (mut fixture, _waiter) = pass_refresh_before_finish(linked, true);
            {
                let held = fixture.scene.real.h0.0.borrow();
                assert!(
                    held.capture.work.awaiting.is_empty(),
                    "the refresh resolved the waiter (linked={linked} leg={leg})"
                );
            }
            fixture.enable_finish_fixture(Vec::new());
            fixture.begin_finish().unwrap();
            assert!(
                matches!(fixture.poll_finish(1), Ok(JointCommitProgress::Pending)),
                "the first poll observes Q (linked={linked} leg={leg})"
            );
            let other;
            if leg == "owner" {
                other = Some(
                    SemanticCapture::in_domain(
                        fixture.scene.real.lane.domain(),
                        TickLimits::default(),
                    )
                    .unwrap(),
                );
            } else {
                other = None;
                fixture.scene.real.h0.0.borrow_mut().capture.stop();
            }
            let held = fixture.scene.real.h0.0.borrow();
            let capture = other.as_ref().unwrap_or(&held.capture);
            let refused = capture.pending_h0_at_q_storage_bytes(
                fixture.machine.retained_raw_for_test().unwrap(),
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter(),
                &fixture.scene.producers,
                fixture.finish.as_ref().unwrap().observer.discovery_domain(),
                fixture
                    .machine
                    .retained_finish_q_for_test()
                    .expect("observed Q"),
            );
            let expected = if leg == "stopped" {
                RawQuantumRefusal::Stopped
            } else {
                RawQuantumRefusal::ForeignCapture
            };
            assert_eq!(
                refused,
                Err(expected),
                "zero waiters still refuse (linked={linked} leg={leg})"
            );
        }
    }
}
