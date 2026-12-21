
/// JK-18 resolution at machine level: an own-cookie unrouted shed
/// finalized before any binding is provisionally disposed, and the
/// first finalize that sees the owner's binding disposes the match
/// (the journal already fenced those records before any key
/// existed), so the first bound seal certifies above the fence
/// instead of degrading on a late barrier. No resolution NOTE (that
/// keeps its other-caller meaning), the owner's own image is never
/// refused, and the bound call that made the seal attempt still
/// joins S1.
#[test]
fn joint_machine_own_cookie_pre_binding_shed_disposes_at_the_first_bound_seal() {
    let mut fixture = MachineScene::new(1);
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    // Quantum 1 must prepare with zero bindings so the shed populates
    // the hold — but its Binding phase would bind the mapped main pid.
    // Fail only that bind with a scripted scan fault, then clear it
    // before the first H0 tick so collection and finalization run real.
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = Some(0);
    fixture.reach_phase("AwaitH0");
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .len(),
        0,
        "quantum 1 binds nothing: its prepare will populate the hold"
    );
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = None;
    fixture.published_labeled("pre-binding-shed", None);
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
    {
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(
            coordinator.semantic_bindings().len(),
            0,
            "nothing binds before the owner does"
        );
        assert!(
            coordinator
                .registry()
                .settled_gaps_for_test()
                .iter()
                .any(|gap| {
                    gap.subject == "semantic calls unrouted"
                        && gap.reason.contains("with 0 bindings")
                }),
            "the own-cookie shed is held pre-binding: {:?}",
            coordinator.registry().gaps()
        );
        assert!(
            coordinator
                .registry()
                .gaps()
                .iter()
                .all(|gap| gap.subject != "pre-binding unrouted calls resolved to other callers"),
            "nothing is forgiven before a binding exists"
        );
        assert_eq!(coordinator.registry().joint_feeds(), 0);
    }
    // The owner binds between the publications; the main pid binds in
    // quantum 2's own Binding phase, before its prepare — production
    // order on both seams. The main pid's quantum-2 call then forces a
    // real bound seal over the late barrier.
    let caller = fixture.scene.bind(foreign.id(), FOREIGN, &[0]);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .len(),
        1,
        "the owner binds between the publications"
    );
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("first-bound-seal", None);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .len(),
        2,
        "quantum 2 binds the mapped main pid before its own prepare: {:?}",
        fixture.scene.real.scene.coordinator.registry().gaps()
    );
    // A third quantum seals again above the disposed position.
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.published_labeled("seal-above-disposed", None);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != "pre-binding unrouted calls resolved to other callers"),
        "an own-cookie match is never noted as another caller's: {:?}",
        coordinator.registry().gaps()
    );
    let main = coordinator.adapter().live_id(std::process::id()).unwrap();
    assert!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.reason != "joint_seal_h3_loss_history_loss"),
        "no bound seal degrades on the disposed shed: {:?}",
        coordinator.registry().gaps()
    );
    assert_eq!(
        coordinator.registry().joint_feeds(),
        1,
        "the main caller's Joint feed seals above the fence"
    );
    let _ = main;
    let mut owner_feeds = coordinator
        .registry()
        .instance_semantic_edges()
        .filter(|record| record.caller == caller)
        .map(|record| record.feed.mode());
    assert_eq!(
        owner_feeds.next(),
        Some(crate::semantics_key_use::FeedMode::S1Only),
        "the owner made no post-binding call, so no birth was offered for it"
    );
    assert!(owner_feeds.next().is_none(), "the owner keeps one S1 edge");
    assert_eq!(
        coordinator
            .registry()
            .settled_gaps_for_test()
            .iter()
            .filter(|gap| gap.subject == "semantic calls unrouted")
            .count(),
        1,
        "every bound call still joins S1: {:?}",
        coordinator.registry().gaps()
    );
}

/// The real command installs the machine even when the journal is unlinked.
/// Its retained publication must not stop servicing that Session's DISCOVERY.
#[test]
fn joint_machine_unlinked_discovery_progresses_with_retained_audit() {
    for positive in [false, true] {
        let mut fixture = MachineScene::unlinked(1);
        if positive {
            fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
        } else {
            fixture.machine.begin_commit(false).unwrap();
        }
        fixture.machine.pose_no_progress_poll_for_test(true);
        fixture.reach_phase("Audited");
        let original = fixture.machine.retained_original_for_test().unwrap();
        let events = fixture.scene.drain.consumption_cut().unwrap();
        let revision = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        let storage = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes;
        fixture.live_discovery = Some(LiveMachineDiscovery::records(300));
        // ScriptedRecords advances its cursor by eight bytes per row.
        for (want_bytes, want_remaining) in [(2048, 44), (2400, 0)] {
            assert_eq!(
                fixture.service(1024).unwrap(),
                crate::inventory_semantics::JointServiceProgress::Pending
            );
            let discovery = fixture.live_discovery.as_ref().unwrap();
            assert_eq!(discovery.consumer(), want_bytes);
            assert_eq!(discovery.remaining(), want_remaining);
            assert!(fixture.machine.retained_original_for_test().unwrap() == original);
            assert!(events.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
            assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Audited");
            let registry = fixture.scene.real.scene.coordinator.registry();
            assert_eq!(registry.published_revision(), revision);
            assert_eq!(registry.semantic_resource_snapshot().charged_bytes, storage);
            assert_eq!(registry.joint_feeds(), 0);
        }
        fixture.machine.pose_no_progress_poll_for_test(false);
        fixture.published();
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .published_revision(),
            revision + 1
        );
    }
}

#[test]
fn joint_machine_unlinked_discovery_fault_preserves_retained_original() {
    for read_error in [false, true] {
        let mut fixture = MachineScene::unlinked(1);
        fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
        fixture.machine.pose_no_progress_poll_for_test(true);
        fixture.reach_phase("Audited");
        let original = fixture.machine.retained_original_for_test().unwrap();
        let events = fixture.scene.drain.consumption_cut().unwrap();
        let revision = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        let mut discovery = LiveMachineDiscovery::bytes(vec![vec![0; 17]]);
        discovery.fail_read = read_error;
        fixture.live_discovery = Some(discovery);
        assert_eq!(fixture.service(1024), Err(SemanticRefusal::Unavailable));
        assert_eq!(
            fixture.machine.disposition_reason(),
            Some(SemanticRefusal::Unavailable)
        );
        assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 1);
        assert!(fixture.machine.retained_original_for_test().unwrap() == original);
        assert!(events.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        assert_eq!(fixture.service(1024), Err(SemanticRefusal::Unavailable));
        assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 1);
        fixture.enable_finish_fixture(Vec::new());
        assert_eq!(fixture.begin_finish(), Err(SemanticRefusal::Unavailable));
        assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 1);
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
    }
}

#[test]
fn joint_machine_unlinked_discovery_preserves_pending_raw() {
    let mut fixture = MachineScene::unlinked(1);
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = Some(0);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
    fixture.reach_phase("AwaitH0");
    let original = fixture
        .machine
        .retained_raw_for_test()
        .unwrap()
        .h0_identity();
    let events = fixture.scene.drain.consumption_cut().unwrap();
    fixture.live_discovery = Some(LiveMachineDiscovery::records(300));
    for (want_bytes, want_remaining) in [(2048, 44), (2400, 0)] {
        assert_eq!(
            fixture.service(1024).unwrap(),
            crate::inventory_semantics::JointServiceProgress::Pending
        );
        let discovery = fixture.live_discovery.as_ref().unwrap();
        assert_eq!(discovery.consumer(), want_bytes);
        assert_eq!(discovery.remaining(), want_remaining);
        assert!(
            fixture
                .machine
                .retained_raw_for_test()
                .unwrap()
                .h0_identity()
                == original
        );
        assert!(events.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "AwaitH0");
    }
}

#[test]
fn joint_machine_unlinked_discovery_respects_work_and_phase_fairness() {
    let mut fixture = MachineScene::unlinked(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
    fixture.live_discovery = Some(LiveMachineDiscovery::records(3));
    let events = fixture.scene.drain.consumption_cut().unwrap();
    assert_eq!(
        fixture.service(0).unwrap(),
        crate::inventory_semantics::JointServiceProgress::Pending
    );
    assert_eq!(
        fixture
            .service_until(1024, Instant::now() - Duration::from_secs(1))
            .unwrap(),
        crate::inventory_semantics::JointServiceProgress::Pending
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 0);
    assert!(events.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    fixture.service(1).unwrap();
    assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 0);
    assert_eq!(fixture.scene.drain.source().remaining(), 1);
    assert!(fixture.machine.retained_raw_for_test().is_some());
    let prefix = fixture.scene.drain.consumption_cut().unwrap();
    fixture.service(2).unwrap();
    assert_eq!(fixture.live_discovery.as_ref().unwrap().consumer(), 8);
    assert_eq!(fixture.live_discovery.as_ref().unwrap().remaining(), 2);
    assert_eq!(fixture.scene.drain.source().remaining(), 0);
    assert!(!prefix.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
}

#[test]
fn joint_machine_discovery_leaf_deadline_does_not_poll() {
    let fixture = MachineScene::unlinked(1);
    let mut held = fixture.scene.real.h0.0.borrow_mut();
    assert_eq!(
        held.capture
            .service_live_discovery_until_with(
                256,
                Instant::now() - Duration::from_secs(1),
                || panic!("an expired quantum cannot read the cursor"),
            )
            .unwrap(),
        0
    );
    assert!(held.capture.pending_discovery_status == CollectionStatus::Complete);
}

#[test]
fn joint_machine_live_discovery_preserves_linked_and_terminal_owners() {
    for state in [
        "linked",
        "gated",
        "finished",
        "exit-retained",
        "finish",
        "foreign",
    ] {
        let mut fixture = if state == "linked" {
            MachineScene::new(1)
        } else {
            MachineScene::unlinked(1)
        };
        fixture.live_discovery = Some(LiveMachineDiscovery::records(1));
        match state {
            "linked" => {}
            "gated" => fixture.scene.real.lane.request_semantic_stop(),
            "finished" => assert!(fixture.scene.real.lane.finish_semantic_stop().is_some()),
            "exit-retained" => {
                fixture
                    .scene
                    .real
                    .lane
                    .note_joint_finish_failure(SemanticRefusal::Unavailable);
                fixture
                    .scene
                    .real
                    .lane
                    .abandon_finish_for_exit(
                        &mut fixture.scene.real.scene.coordinator,
                        "owned fixture disposition",
                    )
                    .unwrap();
            }
            "finish" => {
                fixture.enable_finish_fixture(Vec::new());
                fixture.begin_finish().unwrap();
            }
            "foreign" => {
                let events = fixture
                    .scene
                    .drain
                    .consumption_cut()
                    .unwrap()
                    .events()
                    .clone();
                fixture.scene.producers =
                    SessionDrainProducers::test_pair_unlinked(NativeDomainId::mint(), events);
            }
            _ => unreachable!(),
        }
        let result = fixture.service(1024);
        if state == "linked" {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(SemanticRefusal::Unavailable), "{state}");
        }
        let discovery = fixture.live_discovery.as_ref().unwrap();
        assert_eq!(discovery.calls, 0, "{state}");
        assert_eq!(discovery.consumer(), 0, "{state}");
    }
}

/// Service DD once through its existing owner seam (the Capture's
/// bounded live-discovery service over the scripted drain), exactly
/// the leaf the production Session IO forwards to. Returns the
/// record count the owner consumed.
fn service_dd_as_owner(fixture: &MachineScene, dd: &mut LiveMachineDiscovery) -> usize {
    fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .capture
        .service_live_discovery_until_with(
            crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM,
            Instant::now() + Duration::from_secs(10),
            || {
                anyhow::ensure!(!dd.fail_read, "owned fixture DISCOVERY read failed");
                Ok(dd.drain.dequeue())
            },
        )
        .expect("healthy DD service through the owner seam")
}

/// Linked DD progresses through its owner seam without repolling the
/// original: this test hand-drives the Capture's bounded
/// live-discovery service between machine EVENTS services (one begin
/// per original, one reserved phase credit under tiny budgets), and
/// neither service moves the other's cursor, mints a third cursor,
/// or clears a sticky transport error.
///
/// Honest scope: this test drives the DD owner seam directly
/// (`service_dd_as_owner`); it proves seam capability and
/// non-interference with machine EVENTS service, not production
/// dispatch wiring. Production dispatch wiring is pinned beside it:
/// the inventory driver pumps this seam every hook for linked Joint
/// lanes (`joint_linked_hook_pumps_live_discovery_alongside_machine`),
/// while the machine itself never touches linked DD (pinned above:
/// machine-side DD calls stay zero for linked lanes).
#[test]
fn linked_joint_dd_owner_seam_without_repolling_original() {
    let mut fixture = MachineScene::new(1);
    assert!(
        fixture.scene.producers.journal_linked(),
        "the linked fixture pairs linked producers"
    );
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
    let producers_before = fixture.scene.producers.clone();
    let boundary = fixture.scene.drain.consumption_cut().unwrap();
    // Fixed action/deadline budget: no actions or an expired
    // deadline services nothing and collects nothing.
    assert_eq!(
        fixture.service(0).unwrap(),
        crate::inventory_semantics::JointServiceProgress::Pending
    );
    assert_eq!(
        fixture
            .service_until(1024, Instant::now() - Duration::from_secs(1))
            .unwrap(),
        crate::inventory_semantics::JointServiceProgress::Pending
    );
    assert_eq!(fixture.native.collect_calls, 0);
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    // One original-phase credit begins exactly one original.
    fixture.service(1).unwrap();
    assert_eq!(fixture.native.collect_calls, 1, "one begin per original");
    let original = fixture.machine.retained_original_for_test().unwrap();
    let after_begin = fixture.scene.drain.consumption_cut().unwrap();
    // DD progresses through its owner seam without touching the
    // EVENTS cursor, the retained original, or the collect count.
    let mut dd = LiveMachineDiscovery::records(3);
    assert_eq!(service_dd_as_owner(&fixture, &mut dd), 3);
    assert_eq!(dd.remaining(), 0);
    assert!(dd.consumer() > 0, "the DD cursor advanced");
    assert_eq!(fixture.native.collect_calls, 1, "DD service never repolls");
    assert!(fixture.machine.retained_original_for_test().unwrap() == original);
    assert!(after_begin.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    // The same original publishes under one-action services: still
    // one begin, continuations only, and the producers (the only two
    // cursors) are the same allocations throughout.
    fixture.published();
    assert_eq!(
        fixture.native.collect_calls, 1,
        "the whole original needed exactly one begin"
    );
    assert!(
        fixture.native.continue_calls >= 1,
        "the rest of the original ran continuations only (continue_calls={})",
        fixture.native.continue_calls
    );
    assert!(producers_before.same_producers(&fixture.scene.producers));
    assert_eq!(
        producers_before.events_id(),
        fixture.scene.producers.events_id(),
        "no third EVENTS cursor was minted"
    );
    assert!(
        boundary
            .events()
            .same_allocation(fixture.scene.drain.consumption_cut().unwrap().events()),
        "the EVENTS allocation never changed"
    );
    // Sticky error: a DD read fault at the owner seam latches the
    // transport status; a later healthy DD service still refuses
    // instead of silently clearing it.
    let faulty = MachineScene::new(1);
    let mut bad_dd = LiveMachineDiscovery::records(1);
    bad_dd.fail_read = true;
    let fault = faulty
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .capture
        .service_live_discovery_until_with(
            crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM,
            Instant::now() + Duration::from_secs(10),
            || {
                anyhow::ensure!(!bad_dd.fail_read, "owned fixture DISCOVERY read failed");
                Ok(bad_dd.drain.dequeue())
            },
        );
    assert!(fault.is_err(), "the DD read fault refuses: {fault:?}");
    bad_dd.fail_read = false;
    let retry = faulty
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .capture
        .service_live_discovery_until_with(
            crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM,
            Instant::now() + Duration::from_secs(10),
            || Ok(bad_dd.drain.dequeue()),
        );
    assert!(
        retry.is_err(),
        "the latched transport error stays sticky: {retry:?}"
    );
}

/// Unlinked twin of the linked DD dispatch proof: the fallback path
/// is unchanged — the machine itself services DD inline (the
/// unlinked-only repair), one begin serves the original, and the
/// same budget and cursor rules hold.
#[test]
fn unlinked_joint_services_dd_without_repolling_original() {
    let mut fixture = MachineScene::unlinked(1);
    assert!(
        !fixture.scene.producers.journal_linked(),
        "the unlinked fixture pairs unlinked producers"
    );
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 1);
    let producers_before = fixture.scene.producers.clone();
    fixture.live_discovery = Some(LiveMachineDiscovery::records(3));
    let boundary = fixture.scene.drain.consumption_cut().unwrap();
    assert_eq!(
        fixture.service(0).unwrap(),
        crate::inventory_semantics::JointServiceProgress::Pending
    );
    assert_eq!(
        fixture
            .service_until(1024, Instant::now() - Duration::from_secs(1))
            .unwrap(),
        crate::inventory_semantics::JointServiceProgress::Pending
    );
    assert_eq!(fixture.native.collect_calls, 0);
    assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 0);
    assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    // One credit begins the original; DD waits for a second credit
    // (the reserved original-phase action), then drains inline.
    fixture.service(1).unwrap();
    assert_eq!(fixture.native.collect_calls, 1, "one begin per original");
    assert_eq!(fixture.live_discovery.as_ref().unwrap().calls, 0);
    let original = fixture.machine.retained_original_for_test().unwrap();
    let progress = fixture.service(1024).unwrap();
    let dd = fixture.live_discovery.as_ref().unwrap();
    assert!(dd.calls >= 1, "unlinked DD services inline");
    assert_eq!(dd.remaining(), 0);
    assert!(
        fixture
            .machine
            .retained_original_for_test()
            .is_none_or(|held| held == original)
    );
    if progress != crate::inventory_semantics::JointServiceProgress::Published {
        fixture.published();
    }
    assert_eq!(fixture.native.collect_calls, 1);
    assert!(
        fixture.native.continue_calls >= 1,
        "the rest of the original ran continuations only (continue_calls={})",
        fixture.native.continue_calls
    );
    assert!(producers_before.same_producers(&fixture.scene.producers));
    assert_eq!(
        producers_before.events_id(),
        fixture.scene.producers.events_id()
    );
}

/// Drive a begun Finish one action at a time to its terminal
/// outcome, attempting a running-mode service after the first poll:
/// the attempt must refuse without collecting, and terminal cleanup
/// must stay blocked while the Finish pends (pending detach).
/// Returns (polls, published?) — the refusal case surfaces as Err.
fn finish_beyond_one_poll(
    fixture: &mut MachineScene,
) -> Result<
    (
        usize,
        crate::discovery::engine::inventory_coordinator::BatchReceipt,
    ),
    SemanticRefusal,
> {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    let mut polls = 0;
    for _ in 0..512 {
        polls += 1;
        match fixture.poll_finish(1)? {
            JointCommitProgress::Published(receipt) => return Ok((polls, receipt)),
            JointCommitProgress::Pending => {
                assert!(
                    fixture
                        .scene
                        .real
                        .lane
                        .begin_owned_terminal_cleanup()
                        .is_err(),
                    "detach stays pending while Finish owns the lane"
                );
                if polls == 1 {
                    let collects = fixture.native.collect_calls;
                    assert_eq!(
                        fixture.service(1024),
                        Err(SemanticRefusal::Unavailable),
                        "running service never re-enters a begun Finish"
                    );
                    assert_eq!(
                        fixture.native.collect_calls, collects,
                        "the refused service collected nothing"
                    );
                }
            }
        }
    }
    panic!("Finish must terminate within its finite poll bound");
}

/// Finish, once begun, owns the lane: driven beyond one poll through
/// quiet (no-new-H0) and read-loss windows it still terminates,
/// running service never resumes during or after it, and a latched
/// first refusal survives later polls, services, and a healthy
/// classic status cycle.
#[test]
fn linked_finish_never_reenters_running_service() {
    // Healthy multi-poll finish with no new H0 work after prime.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let (polls, _receipt) =
        finish_beyond_one_poll(&mut fixture).expect("the healthy linked Finish publishes");
    assert!(polls > 1, "Finish was driven beyond one poll ({polls})");
    assert!(fixture.scene.real.lane.is_finished());
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "no running service resumes after Finish"
    );
    assert_eq!(
        fixture.begin_finish(),
        Err(SemanticRefusal::Unavailable),
        "a finished lane never begins a second Finish"
    );

    // Read-loss window: a discarded record inside the finish still
    // terminates the Finish (with an uncertified drain), and running
    // service still cannot re-enter it.
    let mut lossy = MachineScene::new(1);
    lossy.enable_finish_fixture(Vec::new());
    lossy.scene.drain.source_mut().push_discard();
    lossy.begin_finish().unwrap();
    let (lossy_polls, _receipt) =
        finish_beyond_one_poll(&mut lossy).expect("the read-loss Finish still terminates");
    assert!(lossy_polls > 1);
    assert_eq!(
        lossy.scene.real.lane.semantic_summary().final_drain,
        Some(false),
        "read loss forbids a lossless-drain claim"
    );

    // Latched first error: one injected refusal at a real Finish
    // site latches the disposition; later polls return that same
    // first reason, and a healthy classic DD status cycle in
    // between clears nothing. Service refuses (Unavailable) while
    // Finish owns the lane — that branch precedes the latched
    // disposition branch, so service == Err(first) below holds
    // only because this injection site's refusal is Unavailable.
    let mut latched = MachineScene::new(1);
    latched.prime(1);
    latched.enable_finish_fixture(Vec::new());
    latched.begin_finish().unwrap();
    latched
        .machine
        .inject_finish_site_for_test(crate::inventory_semantics::FinishSite::ValidateOwner);
    let first = latched.poll_finish(1).unwrap_err();
    assert_eq!(latched.machine.disposition_reason(), Some(first));
    assert!(latched.machine.finish_disposition_required());
    let mut dd = LiveMachineDiscovery::records(1);
    assert_eq!(service_dd_as_owner(&latched, &mut dd), 1);
    assert_eq!(
        latched.machine.disposition_reason(),
        Some(first),
        "a healthy classic status cycle never clears the latched error"
    );
    assert_eq!(latched.poll_finish(1024), Err(first));
    assert_eq!(latched.service(1024), Err(first));
    assert_eq!(
        latched.machine.disposition_reason(),
        Some(first),
        "the first refusal is kept, never replaced or cleared"
    );
}

/// Unlinked twin: the fallback Finish path keeps the same
/// no-re-entry and sticky-error rules with unlinked producers.
#[test]
fn unlinked_finish_never_reenters_running_service() {
    let mut fixture = MachineScene::unlinked(1);
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let (polls, _receipt) =
        finish_beyond_one_poll(&mut fixture).expect("the healthy unlinked Finish publishes");
    assert!(polls > 1, "Finish was driven beyond one poll ({polls})");
    assert!(fixture.scene.real.lane.is_finished());
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "no running service resumes after Finish"
    );

    // Read-loss window, mirroring the linked twin: a discarded
    // record inside the finish still terminates the Finish (with
    // an uncertified drain), and running service still cannot
    // re-enter it.
    let mut lossy = MachineScene::unlinked(1);
    lossy.enable_finish_fixture(Vec::new());
    lossy.scene.drain.source_mut().push_discard();
    lossy.begin_finish().unwrap();
    let (lossy_polls, _receipt) =
        finish_beyond_one_poll(&mut lossy).expect("the read-loss Finish still terminates");
    assert!(lossy_polls > 1);
    assert_eq!(
        lossy.scene.real.lane.semantic_summary().final_drain,
        Some(false),
        "read loss forbids a lossless-drain claim"
    );

    let mut latched = MachineScene::unlinked(1);
    latched.scene.push(std::process::id(), 0, "C_SignInit", 1);
    latched.published();
    latched.enable_finish_fixture(Vec::new());
    latched.begin_finish().unwrap();
    latched
        .machine
        .inject_finish_site_for_test(crate::inventory_semantics::FinishSite::ValidateOwner);
    let first = latched.poll_finish(1).unwrap_err();
    assert_eq!(latched.machine.disposition_reason(), Some(first));
    assert_eq!(latched.poll_finish(1024), Err(first));
    // Service refuses (Unavailable) while Finish owns the lane;
    // equality with `first` holds because this injection site's
    // refusal is Unavailable (see the linked twin).
    assert_eq!(latched.service(1024), Err(first));
}

#[test]
fn joint_machine_abandon_cancels_an_unapplied_publication() {
    // The exit-hold abandon cancels an unfinished publication the
    // commit prepared but never applied: the cancel clears both
    // halves, stages the named loss gap, and the later plain commit
    // succeeds instead of refusing past the wedge.
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.reach_phase("Audited");
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the prepared commit pends its publication"
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied(),
        "no Audited poll applied it yet"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .is_none(),
        "the Staging finish consumed the prepared batch"
    );
    assert!(
        fixture
            .scene
            .real
            .lane
            .take_joint_frame_for_abandon()
            .is_none(),
        "the fixture drives its machine beside the lane, not inside it"
    );
    let frame = fixture.machine.take_abandoned_frame();
    assert!(frame.is_some(), "the Audited phase retains its frame");
    {
        let scene = &mut fixture.scene.real;
        scene
            .scene
            .coordinator
            .abandon_unfinished_joint_publication(
                &mut scene.lane,
                frame,
                "test abandon".to_string(),
            );
    }
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon clears the unfinished publication"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(subject, _)| subject == "unfinished joint publication abandoned"),
        "the abandon stages its named gap"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}
