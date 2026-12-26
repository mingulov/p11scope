
/// At-Q half of the terminal-drain composition: a refusal pending in
/// the real capture when the collected stop runs at the Q gate lands
/// in the committed final report through the shared first-stop drain
/// (never stranded in the `FinishStopReport` phase), and the union
/// records exactly that contribution as the typed gap.
#[test]
fn joint_collected_stop_at_q_drains_pending_ingress_refusal() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::inventory_semantics::JointServiceProgress;

    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("Finish quiet-prefix Init", None);
    assert_eq!(fixture.reduced(), [2]);
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    for _ in 0..3 {
        let progress = fixture.service(1024).unwrap();
        assert_eq!(progress, JointServiceProgress::Pending);
    }
    fixture.enable_finish_fixture(Vec::new());
    // Arm the at-Q refusal pose: one pending ingress refusal posed
    // atomically with the gate (an interim finish tick would drain an
    // earlier pose through its own report instead).
    {
        let armed = fixture.finish.as_mut().expect("finish fixture enabled");
        armed.pose_pending_refusal_at_stop = true;
    }
    fixture.begin_finish().unwrap();
    let mut saw_stop_ready = false;
    let mut published = false;
    for _ in 0..512 {
        match fixture.poll_finish(1).unwrap() {
            JointCommitProgress::Published(_) => {
                published = true;
                break;
            }
            JointCommitProgress::Pending => {
                saw_stop_ready |= fixture.machine.finish_stop_ready_for_test();
            }
        }
    }
    assert!(published, "the armed finish publishes within its bound");
    assert!(
        saw_stop_ready,
        "the armed finish runs the collected stop union"
    );
    let armed = fixture.finish.as_ref().expect("finish fixture enabled");
    assert_eq!(armed.stops, 1, "exactly one H0 stop ran");
    assert_eq!(
        armed.stop_real_shed, 1,
        "the real at-Q drain carried the pending refusal"
    );
    // The stop's contribution lands in the typed loss row, not stranded.
    // Settle: accumulated sheds disclose before the row assertion.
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
    let gaps = coordinator.registry().gaps();
    let shed: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "refresh interests refused")
        .collect();
    assert_eq!(shed.len(), 1, "exactly the stop shed row fires: {gaps:?}");
    assert!(
        shed[0]
            .reason
            .contains("1 refresh interests refused at the take boundary"),
        "the row names the at-Q count: {}",
        shed[0].reason
    );
}

/// F2 shed half: under a full ledger the same stop composition sheds
/// the stop identity with the cumulative total under the one shed
/// vocabulary, while the count snapshots still max-merge.
#[test]
fn joint_collected_stop_report_sheds_stop_disclosures_past_a_full_ledger() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::discovery::instances::{InstanceId, MAX_INSTANCES, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::inventory_semantics::JointServiceProgress;
    use p11scope_ebpf_common::ImageIdentity;

    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("Finish quiet-prefix Init", None);
    // Fill the namespace ledger to its cap through the drained seam
    // (one entry per distinct image), ahead of the machine's finish.
    let domain = fixture.scene.real.lane.domain();
    let fill: Vec<ReloadNotExcludedReport> = (0..MAX_INSTANCES as u64)
        .map(|cookie| ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(cookie + 1)],
        })
        .collect();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .drain_reload_disclosures_into_ledger(domain, fill, 0, 0, 0);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reload_ledger_for_test()
            .expect("a full ledger projects")
            .identities
            .len(),
        MAX_INSTANCES
    );
    for _ in 0..3 {
        let progress = fixture.service(1024).unwrap();
        assert_eq!(progress, JointServiceProgress::Pending);
    }
    fixture.enable_finish_fixture(Vec::new());
    // Arm past the cap: a fresh image the full ledger must shed.
    {
        let armed = fixture.finish.as_mut().expect("finish fixture enabled");
        armed.stop_disclosures = vec![ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 10_000,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(10_001)],
        }];
        armed.stop_snapshots = (6, 1);
    }
    fixture.begin_finish().unwrap();
    let mut published = false;
    for _ in 0..512 {
        match fixture.poll_finish(1).unwrap() {
            JointCommitProgress::Published(_) => {
                published = true;
                break;
            }
            JointCommitProgress::Pending => {}
        }
    }
    assert!(published, "the armed finish publishes within its bound");
    let coordinator = &fixture.scene.real.scene.coordinator;
    let projected = coordinator
        .reload_ledger_for_test()
        .expect("a full ledger still projects");
    assert_eq!(
        projected.identities.len(),
        MAX_INSTANCES,
        "the ledger never grows past its cap"
    );
    assert_eq!(projected.continued_across_global, 6);
    assert_eq!(projected.joined_across_global, 1);
    assert!(
        !projected
            .identities
            .iter()
            .flat_map(|entry| entry.ids.iter())
            .any(|id| *id == 10_001),
        "the over-cap stop identity sheds"
    );
    // Settle: accumulated sheds disclose before the row assertion.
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
    let gaps = coordinator.registry().gaps();
    let shed_gaps: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "reload disclosure identities shed")
        .collect();
    assert_eq!(shed_gaps.len(), 1, "one shed gap fires: {gaps:?}");
    assert_eq!(
        shed_gaps[0].reason,
        "1 disclosed identities shed past accumulator caps; the count snapshots stay exact",
        "the gap carries the cumulative total: {:?}",
        shed_gaps[0].reason
    );
}

/// The staged "joint finish made no progress" gaps on a fixture.
fn no_progress_gaps(fixture: &MachineScene) -> Vec<(String, String)> {
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish made no progress")
        .collect()
}

/// A finish whose Audited polls stop making progress must end
/// finitely: after the wall-time bound it bails with a named,
/// disclosed refusal instead of polling Pending forever. The posed
/// stall stands in for the live-only H3 veto (held scenes always
/// resolve it): rapid polls alone must never trip (the horizon is
/// wall time, identical on the retained wait and the winding tick
/// path), while a stall past the bound trips on its next poll. The
/// bound, the gap, the recorded trip cause and the kept tags are
/// what this pins. The unposed control publishes normally.
#[test]
fn joint_machine_finish_no_progress_bound_refuses_with_named_gap() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    // The bound is 6 s (the retained 600-poll horizon at the 10 ms
    // retained cadence). One posed poll takes microseconds, so a
    // 100 ms margin pins the boundary within 2% without flake.
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    for wedged in [true, false] {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
        fixture.published_labeled("Finish stall-prefix Init", None);
        assert_eq!(fixture.reduced(), [2]);
        fixture.scene.push(std::process::id(), 0, "C_SignFinal", 3);
        fixture.enable_finish_fixture(Vec::new());
        fixture.begin_finish().unwrap();
        fixture.machine.pose_no_progress_poll_for_test(wedged);
        if wedged {
            // Drive to Audited first (bounded): discovery and the
            // advance take a handful of polls, none of them stalls.
            for _ in 0..700 {
                if fixture.machine.diagnostic_snapshot_for_test().0 == "Audited" {
                    break;
                }
                match fixture.poll_finish(1) {
                    Ok(JointCommitProgress::Pending) => {}
                    other => panic!("must reach Audited before the bound: {other:?}"),
                }
            }
            assert_eq!(
                fixture.machine.diagnostic_snapshot_for_test().0,
                "Audited",
                "the stall is posed in Audited"
            );
            let mut audited_polls = 0u64;
            // Rapid polls alone never trip: 650 posed polls (past
            // the old 600-poll count) stay Pending with no gap and
            // no latch, since only milliseconds elapse.
            for n in 0..650 {
                assert_eq!(
                    fixture.machine.diagnostic_snapshot_for_test().0,
                    "Audited",
                    "the posed stall stays Audited (rapid poll {n})"
                );
                match fixture.poll_finish(1) {
                    Ok(JointCommitProgress::Pending) => audited_polls += 1,
                    other => panic!("rapid poll {n} must stay Pending: {other:?}"),
                }
            }
            assert!(
                no_progress_gaps(&fixture).is_empty(),
                "rapid polls disclose no wedge gap"
            );
            assert!(
                !fixture.machine.finish_disposition_required(),
                "rapid polls latch nothing"
            );
            assert_eq!(
                fixture.machine.finish_no_progress_trip_for_test(),
                None,
                "rapid polls record no trip"
            );
            // Just under the bound stays Pending.
            fixture.machine.set_finish_no_progress_since_for_test(Some(
                std::time::Instant::now() - (bound - margin),
            ));
            match fixture.poll_finish(1) {
                Ok(JointCommitProgress::Pending) => audited_polls += 1,
                other => panic!("the just-under stall must stay Pending: {other:?}"),
            }
            assert!(
                no_progress_gaps(&fixture).is_empty(),
                "the just-under stall discloses no wedge gap"
            );
            assert!(
                !fixture.machine.finish_disposition_required(),
                "the just-under stall latches nothing"
            );
            // Just over the bound trips on the next poll.
            fixture.machine.set_finish_no_progress_since_for_test(Some(
                std::time::Instant::now() - (bound + margin),
            ));
            match fixture.poll_finish(1) {
                Err(SemanticRefusal::Unavailable) => audited_polls += 1,
                other => panic!("the over-bound stall must refuse: {other:?}"),
            }
            // The wedged publication stands in front of the commit (as
            // with every mid-publication error), so the gap stages but
            // cannot commit here; the staged pair is the disclosure the
            // next commit carries.
            let gaps = no_progress_gaps(&fixture);
            assert_eq!(gaps.len(), 1, "the refusal is disclosed exactly once");
            assert_eq!(
                gaps[0].1,
                format!(
                    "6s without progress across {audited_polls} consecutive finish polls in \
                     Audited; abandoning the finish for exit; \
                     h0_below=Some(4), staged_max=Some(3), floor=None"
                ),
                "the gap names the stall in time"
            );
            let trip = fixture
                .machine
                .finish_no_progress_trip_for_test()
                .expect("the trip records its cause for the exit hold");
            assert_eq!(
                trip.polls, audited_polls as u32,
                "the trip counts every consecutive stall poll"
            );
            assert!(
                trip.stalled >= bound,
                "the trip stalls at least the bound: {:?}",
                trip.stalled
            );
            let audit = fixture.machine.diagnostic_audit_for_test();
            assert!(
                audit.is_some_and(|(_, h3, _, _, _)| h3 == "Clean"),
                "the retained audit tags are kept: {audit:?}"
            );
            assert!(
                fixture.machine.finish_disposition_required(),
                "the refusal latches the finish disposition"
            );
            assert!(
                fixture.machine.finish_begun(),
                "the finish retains its control past the refusal"
            );
        } else {
            let mut published = false;
            for _ in 0..700 {
                match fixture.poll_finish(1) {
                    Ok(JointCommitProgress::Published(_)) => {
                        published = true;
                        break;
                    }
                    Ok(JointCommitProgress::Pending) => {}
                    Err(reason) => panic!("the unposed finish must publish: {reason:?}"),
                }
            }
            assert!(published, "the unposed finish publishes within its bound");
            assert_eq!(
                fixture.machine.finish_no_progress_trip_for_test(),
                None,
                "the healthy finish records no trip"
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
                    .all(|gap| gap.subject != "joint finish made no progress"),
                "the healthy finish discloses no wedge gap"
            );
            assert!(fixture.scene.real.lane.is_finished());
        }
    }
}

/// The staged "joint audit made no progress" gaps on a fixture.
fn audit_no_progress_gaps(fixture: &MachineScene) -> Vec<(String, String)> {
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "joint audit made no progress")
        .collect()
}

/// A running commit whose Audited polls stop making progress must end
/// finitely too: the live wedge sat in Audited on the running commit
/// path (no Finish), spending nothing and publishing nothing, until the
/// retained exit wait gave up a minute after the deadline. The running
/// bound uses the same wall-time horizon as the finish bound: rapid
/// polls alone never trip, a stall just under the bound stays Pending,
/// and a stall past it refuses once with a named gap, records its trip
/// for the hold's stderr line, latches the disposition and keeps the
/// retained frame (the abandon path needs it). The finish bound stays
/// silent. The unposed control publishes with no trip and no gap.
#[test]
fn joint_machine_running_audit_no_progress_bound_refuses_with_named_gap() {
    use crate::inventory_semantics::JointServiceProgress;
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    for wedged in [true, false] {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
        fixture.machine.pose_no_progress_poll_for_test(wedged);
        if wedged {
            fixture.reach_phase("Audited");
            let mut audited_polls = 0u64;
            for n in 0..650 {
                assert_eq!(
                    fixture.machine.diagnostic_snapshot_for_test().0,
                    "Audited",
                    "the posed stall stays Audited (rapid poll {n})"
                );
                match fixture.service(1) {
                    Ok(JointServiceProgress::Pending) => audited_polls += 1,
                    other => panic!("rapid poll {n} must stay Pending: {other:?}"),
                }
            }
            assert!(
                audit_no_progress_gaps(&fixture).is_empty(),
                "rapid polls disclose no wedge gap"
            );
            assert_eq!(
                fixture.machine.disposition_reason(),
                None,
                "rapid polls latch nothing"
            );
            assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
            fixture.machine.set_finish_no_progress_since_for_test(Some(
                std::time::Instant::now() - (bound - margin),
            ));
            match fixture.service(1) {
                Ok(JointServiceProgress::Pending) => audited_polls += 1,
                other => panic!("the just-under stall must stay Pending: {other:?}"),
            }
            assert!(
                audit_no_progress_gaps(&fixture).is_empty(),
                "the just-under stall discloses no wedge gap"
            );
            assert_eq!(fixture.machine.disposition_reason(), None);
            fixture.machine.set_finish_no_progress_since_for_test(Some(
                std::time::Instant::now() - (bound + margin),
            ));
            match fixture.service(1) {
                Err(SemanticRefusal::Unavailable) => audited_polls += 1,
                other => panic!("the over-bound stall must refuse: {other:?}"),
            }
            let gaps = audit_no_progress_gaps(&fixture);
            assert_eq!(gaps.len(), 1, "the refusal is disclosed exactly once");
            assert_eq!(
                gaps[0].1,
                format!(
                    "6s without progress across {audited_polls} consecutive commit polls in \
                     Audited; abandoning the stuck frame; \
                     h0_below=Some(3), staged_max=Some(2), floor=None"
                ),
                "the gap names the stall in time"
            );
            let trip = fixture
                .machine
                .audit_no_progress_trip_for_test()
                .expect("the trip records its cause for the hold");
            assert_eq!(trip.polls, audited_polls as u32);
            assert!(trip.stalled >= bound, "{:?}", trip.stalled);
            assert_eq!(
                fixture.machine.finish_no_progress_trip_for_test(),
                None,
                "a running stall is not a finish stall"
            );
            assert!(
                no_progress_gaps(&fixture).is_empty(),
                "a running stall stages no finish gap"
            );
            assert_eq!(
                fixture.machine.diagnostic_snapshot_for_test().0,
                "Audited",
                "the retained frame is kept for the abandon"
            );
            assert_eq!(
                fixture.machine.disposition_reason(),
                Some(SemanticRefusal::Unavailable),
                "the refusal latches the running disposition"
            );
            // A latched machine refuses at once on later polls: the
            // wedge cannot spin past its bound.
            assert_eq!(fixture.service(1), Err(SemanticRefusal::Unavailable));
            assert_eq!(audit_no_progress_gaps(&fixture).len(), 1);
        } else {
            fixture.published_labeled("running stall control", None);
            assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
            assert_eq!(fixture.machine.disposition_reason(), None);
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != "joint audit made no progress"),
                "the healthy commit discloses no wedge gap"
            );
        }
    }
}

/// The foreign image of the step-3 shape: a short-lived process that is
/// never a caller.
const FOREIGN: ImageIdentity = ImageIdentity {
    task_cookie: 184,
    exec_id: 0,
};

/// A process the kernel could not name.
const NAMELESS: ImageIdentity = ImageIdentity {
    task_cookie: 0,
    exec_id: 0,
};

/// Stage a call from a foreign process that never becomes a caller: its
/// image is known only while the call is encoded. A finished call reaches
/// S1, which sheds it as unobserved; an in-flight call (BEGIN only) is
/// journal staging S1 never sees, and nobody knows whose it is.
fn push_unbound_foreign_call(
    fixture: &mut MachineScene,
    sequence: u64,
    finished: bool,
) -> OwnedStoppedChild {
    let foreign = OwnedStoppedChild::new();
    let pin = fixture.scene.real.h0.0.borrow().io.targets[&std::process::id()]
        .0
        .clone();
    fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .io
        .targets
        .insert(foreign.id(), (pin, if finished { FOREIGN } else { NAMELESS }));
    if finished {
        fixture
            .scene
            .push(foreign.id(), 0, "C_CreateObject", sequence);
    } else {
        let (begin, _) = fixture
            .scene
            .encoded(foreign.id(), 0, "C_CreateObject", sequence);
        fixture.scene.drain.source_mut().push_record(begin.to_vec());
    }
    fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .io
        .targets
        .remove(&foreign.id());
    foreign
}

fn unbound_staging(fixture: &MachineScene) -> std::collections::BTreeSet<(u64, u64)> {
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .unbound_staging_images_for_test()
}

/// Advance exactly `count` real coordinator passes (real Pid catalog
/// collect + apply + commit) for a live helper child, without
/// publishing any machine quantum: pass-counted clocks move while the
/// joint machine state stands still. The helper child is unrelated to
/// the scripted callers, and reconcile proves liveness by pin rather
/// than catalog membership, so scripted edges survive the applies.
/// The bare commits publish the pass without the machine; with no
/// staged semantic batch (the case after a publication), no finalize
/// batch runs.
fn advance_passes(fixture: &mut MachineScene, count: usize) {
    let helper = OwnedStoppedChild::new();
    let pid = helper.id();
    for _ in 0..count {
        let catalog = fixture.scene.real.scene.coordinator.collector(
            InventoryScope::Pid(pid),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )()
        .expect("a real catalog for the helper child");
        let scene = &mut fixture.scene.real.scene;
        scene.coordinator.apply_catalog(
            catalog,
            &mut crate::discovery::engine::inventory::UnavailableImageGuard,
            &mut scene.identity,
            u64::MAX,
            now_ns(),
        );
        scene.coordinator.commit_batch(false).unwrap();
    }
}

/// A seal that can only be retried, with nothing delivered, is no
/// progress: the running Audited bound ends it with a named gap instead
/// of spinning its retry budget until the run deadline. (The orphaned
/// in-flight BEGIN first spends its one grace frame; the frame after
/// it can only retry.)
#[test]
fn joint_machine_retry_without_delivery_trips_the_running_bound() {
    use crate::inventory_semantics::JointServiceProgress;
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    // The foreign child starts well after the lane attached.
    std::thread::sleep(std::time::Duration::from_millis(100));
    // A foreign call still in flight: no S1 call to shed, so the journal
    // keeps unbound staging that no bound key can account for.
    let _foreign = push_unbound_foreign_call(&mut fixture, 2, false);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    // The BEGIN in flight at the first cut is that frame's future input
    // (its one grace frame): the transaction publishes.
    fixture.published_labeled("in-flight-unbound-grace", None);
    // It never returns: the next frame it still bars retries.
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.reach_phase("Audited");
    for n in 0..64 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Pending) => {}
            other => panic!("the blocked seal stays Pending (poll {n}): {other:?}"),
        }
    }
    assert_eq!(
        unbound_staging(&fixture),
        std::collections::BTreeSet::from([(0, 0)]),
        "the foreign call is the only unbound staging"
    );
    assert!(audit_no_progress_gaps(&fixture).is_empty());
    fixture
        .machine
        .set_finish_no_progress_since_for_test(Some(std::time::Instant::now() - (bound + margin)));
    match fixture.service(1024) {
        Err(SemanticRefusal::Unavailable) => {}
        other => panic!("a retry-only seal past the bound must refuse: {other:?}"),
    }
    let gaps = audit_no_progress_gaps(&fixture);
    assert_eq!(gaps.len(), 1, "the stall is named once: {gaps:?}");
    assert!(
        fixture.machine.audit_no_progress_trip_for_test().is_some(),
        "the trip is recorded for the hold"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
}

/// The live step-3 shape: a foreign process's finished call that S1 sheds
/// as another caller's no longer holds the bound key's seal. The journal
/// refuses that image, its staging drops, and the transaction publishes
/// with the bound Joint feed intact.
#[test]
fn joint_machine_other_caller_finished_call_does_not_hold_the_bound_seal() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let _foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-finished-call", None);
    let adapter = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter();
    assert!(
        adapter.image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "the other caller's image is refused in the journal"
    );
    assert!(unbound_staging(&fixture).is_empty(), "its staging dropped");
    // Settle: accumulated sheds disclose before the row assertion.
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
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 1, "the bound Joint feed continues");
    assert!(
        registry
            .settled_gaps_for_test()
            .iter()
            .any(|gap| gap.subject == "semantic calls unrouted from other callers"),
        "the foreign call stays disclosed"
    );
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// A process refused as another caller that binds later never enters
/// Joint with the hole its refused history left: it stays S1, named, and
/// the existing bound feed is untouched.
#[test]
fn joint_machine_refused_other_caller_binding_later_stays_s1_named() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-refused", None);
    // JK-19b: expire the lift window before the late S1-only bind, so
    // this twin still exercises the refused-image path (bind after
    // grace never lifts). The grace is pass-counted: real pass applies
    // expire it, publications alone never do.
    advance_passes(&mut fixture, 4);
    let caller = fixture.scene.bind(foreign.id(), FOREIGN, &[0]);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("late-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        1,
        "the refused process never gains a Joint feed"
    );
    assert!(
        registry.gaps().iter().any(|gap| gap.caller == Some(caller)
            && gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_image_refused"),
        "the late binding names why it stays S1: {:?}",
        registry.gaps()
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "the refusal is never lifted"
    );
}

/// JK-19b fast bind (browser-bootstrap): a foreign image that sheds
/// before binding, then binds within grace, lifts its shed-taint and
/// enters Joint — it does not stay S1. Its pre-bind sheds stay
/// first-observed / not attributed via the attach fallback.
#[test]
fn joint_machine_shed_taint_lifts_when_image_binds_within_grace() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-sheds", None);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "shed-taints still land at once"
    );
    let caller = fixture.scene.bind(foreign.id(), FOREIGN, &[0]);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("fast-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        2,
        "the fast-bound image gains a Joint feed"
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "binding within grace lifts the shed-taint"
    );
    // JK-19b residue: the lift does not rewrite history. The bind
    // named joint_image_refused while the image was still refused
    // (its first calls genuinely were not tracked); the gap row stays
    // while the feed tracks from the lift on.
    assert!(
        registry.gaps().iter().any(|gap| gap.caller == Some(caller)
            && gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_image_refused"),
        "the lifted image keeps its refused gap row: {:?}",
        registry.gaps()
    );
}

/// The same late binding as above, but through the production admission
/// path (selection, H0 refresh, consume) instead of the test-only bind:
/// a refused process still never enters Joint. It stays S1, named, and
/// the existing bound feed is untouched. This test never calls the
/// test-only bind, so only the production naming can satisfy it.
#[test]
fn joint_machine_refused_image_production_binding_stays_s1_named() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-refused", None);
    // JK-19b: expire the lift window before the late production bind, so
    // this twin still exercises the refused-image path (bind after grace
    // never lifts). The grace is pass-counted: real pass applies expire
    // it, publications alone never do.
    advance_passes(&mut fixture, 4);
    let caller = super::super::sem1_feed::admit_mapped(&mut fixture.scene.real, foreign.id());
    super::super::sem1_feed::production_bind(
        &mut fixture.scene.real,
        caller,
        foreign.id(),
        FOREIGN,
    );
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("late-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        1,
        "the refused process never gains a Joint feed"
    );
    assert!(
        registry.gaps().iter().any(|gap| gap.caller == Some(caller)
            && gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_image_refused"),
        "the late binding names why it stays S1: {:?}",
        registry.gaps()
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "the refusal is never lifted"
    );
}
