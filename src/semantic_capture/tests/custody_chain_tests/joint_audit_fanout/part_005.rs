
impl FinishCustody {
    fn observe(fixture: &MachineScene) -> Self {
        let coordinator = &fixture.scene.real.scene.coordinator;
        let held = fixture.scene.real.h0.0.borrow();
        Self {
            raw: fixture
                .machine
                .retained_raw_for_test()
                .map(RawJointQuantum::h0_identity),
            boundary: fixture.scene.drain.consumption_cut().unwrap(),
            revision: coordinator.registry().published_revision(),
            h3: coordinator.reference_h3_audit_state(),
            frontier: coordinator.joint_capture().adapter().consumed_frontier(),
            publication_pending: coordinator.publication_pending(),
            roles: coordinator.joint_capture().ledger().roles_for_test(),
            claims: coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            model: coordinator.joint_capture().model().project(),
            charged: coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes,
            stops: fixture.finish.as_ref().unwrap().stops,
            preparations: fixture.native.preparations.len(),
            validations: held.validations,
            finished: fixture.scene.real.lane.is_finished(),
            stopped: held.capture.stop.stopped,
        }
    }

    fn assert_unchanged(&self, fixture: &MachineScene) {
        let after = Self::observe(fixture);
        assert!(after.raw == self.raw);
        assert!(after.boundary.same_boundary(&self.boundary));
        assert_eq!(after.revision, self.revision);
        assert_eq!(after.h3, self.h3);
        assert!(after.frontier == self.frontier);
        assert_eq!(after.publication_pending, self.publication_pending);
        assert_eq!(after.roles, self.roles);
        assert!(after.claims == self.claims);
        assert!(after.model == self.model);
        assert_eq!(after.charged, self.charged);
        assert_eq!(after.stops, self.stops);
        assert_eq!(after.preparations, self.preparations);
        assert_eq!(after.validations, self.validations);
        assert_eq!(after.finished, self.finished);
        assert_eq!(after.stopped, self.stopped);
    }
}

/// The real caller/mapping admission already exists, but no ordinary machine
/// service or H8 grant precedes Finish. Q must retain that original absence of
/// a grant without making the first actual admission unusable later.
#[test]
fn joint_machine_collected_finish_first_unread_work_reaches_h9() {
    use crate::discovery::caller_registry::MappingState;

    let mut fixture = MachineScene::new(1);
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(fixture.machine.retained_drain_grant_for_test().is_none());
    assert!(fixture.machine.retained_raw_for_test().is_none());
    assert!(fixture.native.preparations.is_empty());
    assert!(fixture.native.birth_outcomes.is_empty());
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .len(),
        0
    );
    let pid = std::process::id();
    let caller = fixture
        .scene
        .real
        .scene
        .coordinator
        .adapter()
        .live_id(pid)
        .unwrap();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .modules()
            .any(|module| {
                module.key == fixture.scene.real.modules[0].0
                    && fixture
                        .scene
                        .real
                        .scene
                        .coordinator
                        .registry()
                        .edge(caller, module.id)
                        .is_some_and(|edge| edge.mapping == MappingState::Mapped)
            }),
        "first work uses the fixture's actual preexisting caller/mapping admission"
    );
    for (name, sequence) in [("C_CreateObject", 1), ("C_SignInit", 2), ("C_SignFinal", 3)] {
        fixture.scene.push(pid, 0, name, sequence);
    }
    let unread = fixture.scene.drain.consumption_cut().unwrap();
    assert!(!unread.is_drained());
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 6);
    fixture.enable_finish_fixture(Vec::new());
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
    fixture.begin_finish().unwrap();
    assert!(unread.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
    assert!(fixture.machine.retained_drain_grant_for_test().is_none());
    assert!(fixture.scene.real.lane.tick(&[]).is_err());
    assert!(
        fixture
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_err()
    );
    let zero = FinishCustody::observe(&fixture);
    fixture.poll_finish(0).unwrap();
    zero.assert_unchanged(&fixture);

    let mut first_raw = None;
    let mut refusal = None;
    for _ in 0..512 {
        let progress = fixture.poll_finish(1);
        if let Some(raw) = fixture.machine.retained_raw_for_test() {
            let original = *first_raw.get_or_insert(raw.h0_identity());
            assert!(
                original == raw.h0_identity(),
                "the first owned collection is retained"
            );
        }
        assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
        assert!(!fixture.scene.real.lane.is_finished());
        assert_eq!(fixture.finish.as_ref().unwrap().stops, 0);
        assert!(
            fixture
                .scene
                .real
                .lane
                .begin_owned_terminal_cleanup()
                .is_err()
        );
        match progress {
            Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending) => {}
            Ok(
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_),
            ) => {
                panic!("Finish cannot publish before observing the useful last return while live");
            }
            Err(reason) => {
                // Preserve a diagnostic for the intended current guard RED;
                // unrelated fixture/owner/capacity errors are not this seam.
                assert_eq!(reason, SemanticRefusal::Unavailable);
                let q = fixture.machine.retained_finish_q_for_test().unwrap();
                let grant = fixture
                    .machine
                    .retained_drain_grant_for_test()
                    .expect("only the actual original admission may change None to Some");
                assert!(grant.matches_producers(&fixture.scene.producers));
                assert!(!q.matches_retained_grant(grant));
                let raw = fixture.machine.retained_raw_for_test().unwrap();
                let adapter = fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter();
                raw.validate_preparation(adapter, &fixture.scene.producers)
                    .unwrap();
                raw.validate_collected_q(
                    &fixture.scene.producers,
                    fixture.finish.as_ref().unwrap().observer.discovery_domain(),
                    q,
                )
                .unwrap();
                refusal = Some(reason);
                break;
            }
        }
        if fixture.reduced() == [3]
            && fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .published_revision()
                == revision + 1
            && !fixture.scene.real.scene.coordinator.publication_pending()
        {
            break;
        }
    }
    assert_eq!(
        fixture.reduced(),
        [3],
        "the first real New/claim and its last return must reach actual H9 before Stop; refusal={refusal:?}, phase={:?}, native_births={:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
        fixture.native.birth_outcomes
    );
    assert!(first_raw.is_some());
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
    assert!(fixture.ready_birth(0).is_some());
    assert_eq!(
        fixture
            .native
            .birth_outcomes
            .iter()
            .filter(|(_, result)| result.is_ok())
            .count(),
        1
    );
    assert!(
        fixture.native.absence_reads.is_empty(),
        "Q starts no fresh absence acquisition"
    );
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
    assert_eq!(fixture.native.preparations.len(), 1);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state()
            .0,
        h3.0 + 1
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    assert!(
        fixture
            .scene
            .drain
            .consumption_cut()
            .unwrap()
            .clean_successor_of(&unread)
    );
    let q = fixture.machine.retained_finish_q_for_test().unwrap();
    assert!(q.matches_owner(
        &fixture.scene.producers,
        fixture.finish.as_ref().unwrap().observer.discovery_domain()
    ));
    assert!(q.events_at_bound(&fixture.scene.drain.consumption_cut().unwrap()));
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

    // The final empty original still owes real physical-tail processing while
    // Capture is live; no receipt or initial grant can substitute for it.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_mark_tail(caller);
    let raises = fixture.scene.real.h0.0.borrow().io.script.raises;
    let receipt = fixture.finish_published();
    assert_eq!(receipt.registry_published, revision + 2);
    assert_eq!(fixture.native.preparations.len(), 2);
    let finish = fixture.finish.as_ref().unwrap();
    assert_eq!(
        (finish.stop_requests, finish.q_observations, finish.stops),
        (1, 1, 1)
    );
    let stopped = finish.at_stop.as_ref().unwrap();
    assert!(
        Some(stopped.raw) != first_raw,
        "the final empty Raw is its own original"
    );
    assert_eq!(stopped.reduced, 3);
    assert_eq!(stopped.revision, revision + 1);
    assert!(fixture.scene.real.h0.0.borrow().io.script.raises > raises);
    assert_eq!(
        fixture.scene.real.h0.0.borrow().validations,
        stopped.validations
    );
    assert_eq!(fixture.reduced(), [3]);
    assert!(fixture.scene.real.lane.is_finished());
    assert!(
        fixture
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_ok()
    );
    let completed = FinishCustody::observe(&fixture);
    assert!(fixture.poll_finish(1).is_err());
    completed.assert_unchanged(&fixture);
}

/// Stopping before the final return's real seal, or applying a physical tail
/// only after Capture.stop, must fail this useful reduction/order control.
#[test]
fn joint_machine_collected_finish_preserves_last_return_before_stopped() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("Finish prior Init", None);
    assert_eq!(fixture.reduced(), [2]);
    fixture.scene.push(std::process::id(), 0, "C_SignFinal", 3);
    fixture.enable_finish_fixture(Vec::new());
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
    fixture.begin_finish().unwrap();
    assert!(
        fixture.scene.real.lane.tick(&[]).is_err(),
        "ordinary H0 admission is gated"
    );
    let mut saw_last_return = false;
    let mut last_return_published = false;
    for _ in 0..512 {
        assert!(matches!(
            fixture.poll_finish(1).unwrap(),
            crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending
        ));
        assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
        assert_eq!(fixture.finish.as_ref().unwrap().stops, 0);
        if fixture.reduced() == [3] && !saw_last_return {
            saw_last_return = true;
            assert!(fixture.scene.real.scene.coordinator.publication_pending());
        }
        if saw_last_return {
            assert_eq!(fixture.reduced(), [3]);
            let current_revision = fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .published_revision();
            assert!(current_revision <= revision + 1);
            if current_revision == revision + 1
                && !fixture.scene.real.scene.coordinator.publication_pending()
            {
                last_return_published = true;
                break;
            }
        }
    }
    assert!(
        saw_last_return,
        "the last original reaches actual H9 before Stop"
    );
    assert!(
        last_return_published,
        "the actual original publishes before Stop"
    );
    assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
    assert_eq!(fixture.finish.as_ref().unwrap().stops, 0);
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
    // A nonempty physical tail belongs to the final original. Its actual
    // Capture.apply_physical_gaps must run while that Capture is still live.
    let caller = fixture
        .scene
        .real
        .scene
        .coordinator
        .adapter()
        .live_id(std::process::id())
        .unwrap();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_mark_tail(caller);
    let raises = fixture.scene.real.h0.0.borrow().io.script.raises;
    let receipt = fixture.finish_published();
    assert!(receipt.registry_published > revision + 1);
    let finish = fixture.finish.as_ref().unwrap();
    assert_eq!(
        (finish.stop_requests, finish.q_observations, finish.stops),
        (1, 1, 1)
    );
    let at_stop = finish.at_stop.as_ref().unwrap();
    assert_eq!(at_stop.reduced, 3);
    assert!(at_stop.revision > revision);
    assert_eq!(
        at_stop.h3.0,
        h3.0 + 1,
        "the useful original finishes its own H3 before Stop"
    );
    assert!(
        fixture.scene.real.h0.0.borrow().io.script.raises > raises,
        "the genuine physical tail was applied before actual Stop"
    );
    assert_eq!(
        fixture.scene.real.h0.0.borrow().validations,
        at_stop.validations,
        "no Current validation is deferred until after Stopped"
    );
    assert_eq!(fixture.reduced(), [3]);
    assert!(fixture.scene.real.lane.tick(&[]).is_err());
    assert!(
        fixture
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_ok()
    );
}

/// A stop after a quiet period must not strand a row that landed
/// since the last idle pull: the finish's first advance takes a fresh
/// pull like a requested Running commit, so the landed row is
/// collected and its effects publish before the finish completes.
#[test]
fn joint_machine_finish_collects_row_landed_after_idle_poll() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("Finish idle-prefix Init", None);
    assert_eq!(fixture.reduced(), [2]);
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    // Three idle services against the empty drain, as between live
    // commit batches: quiet, publishing nothing, leaving Collecting
    // on its stale no-backlog poll.
    for _ in 0..3 {
        let progress = fixture.service(1024).unwrap();
        assert_eq!(progress, JointServiceProgress::Pending);
    }
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision,
        "idle service publishes nothing"
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Collecting"
    );
    // The row lands after the last idle pull; the stop begins the finish.
    fixture.scene.push(std::process::id(), 0, "C_SignFinal", 3);
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let mut published = false;
    let mut errored = None;
    for _ in 0..512 {
        match fixture.poll_finish(1) {
            Ok(JointCommitProgress::Published(_)) => {
                published = true;
                break;
            }
            Ok(JointCommitProgress::Pending) => {}
            Err(reason) => {
                errored = Some(reason);
                break;
            }
        }
    }
    assert!(
        published,
        "the finish publishes within its bound; stuck at snapshot={:?} audit={:?} errored={errored:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
        fixture.machine.diagnostic_audit_for_test(),
    );
    assert_eq!(
        fixture.scene.drain.source_mut().remaining(),
        0,
        "the finish collects the row that landed before its begin"
    );
    assert_eq!(
        fixture.reduced(),
        [3],
        "the landed row's effects publish before the finish completes"
    );
}

/// The same stranded-row shape through a requested commit's fresh
/// pull: one service after the begin sets the pulled flag and pulls
/// empty; a row landing before the next service must still be
/// collected by the finish the stop begins, not bound over.
#[test]
fn joint_machine_finish_collects_row_after_requested_pull() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.published_labeled("Finish requested-prefix Init", None);
    assert_eq!(fixture.reduced(), [2]);
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    fixture.machine.begin_commit(false).unwrap();
    // One service: the requested demand takes its fresh pull past the
    // idle-era poll and yields on the empty drain.
    assert_eq!(
        fixture.service(1024).unwrap(),
        JointServiceProgress::Pending
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Collecting"
    );
    // The row lands after that pull; the stop begins the finish.
    fixture.scene.push(std::process::id(), 0, "C_SignFinal", 3);
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let mut published = false;
    let mut errored = None;
    for _ in 0..512 {
        match fixture.poll_finish(1) {
            Ok(JointCommitProgress::Published(_)) => {
                published = true;
                break;
            }
            Ok(JointCommitProgress::Pending) => {}
            Err(reason) => {
                errored = Some(reason);
                break;
            }
        }
    }
    assert!(
        published,
        "the finish publishes within its bound; stuck at snapshot={:?} audit={:?} errored={errored:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
        fixture.machine.diagnostic_audit_for_test(),
    );
    assert_eq!(
        fixture.scene.drain.source_mut().remaining(),
        0,
        "the finish collects the row that landed after the requested pull"
    );
    assert_eq!(
        fixture.reduced(),
        [3],
        "the landed row's effects publish before the finish completes"
    );
}

/// The quiet finish keeps its fast path: with nothing landed since
/// the last idle pull, the finish still completes through the empty
/// stop shortcut, costing at most one extra pull.
#[test]
fn joint_machine_finish_without_landed_row_publishes() {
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
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Collecting"
    );
    fixture.enable_finish_fixture(Vec::new());
    fixture.begin_finish().unwrap();
    let mut polls = 0usize;
    let mut saw_stop_ready = false;
    let mut published = false;
    for _ in 0..512 {
        polls += 1;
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
    // The quiet finish is an exact, derived count, not a tuned bound:
    // the base finish takes 14 polls, the fresh-pull guard one more
    // pull, and the post-publish phase (Phase::PublishedLossPoll) one
    // budgeted pass per loss lookup it makes: the EVENTS ring loss,
    // the length-stash insert loss and the length-stash mismatch loss.
    // A one-action poll buys at most one lookup, so each lookup costs
    // one poll.
    const QUIET_FINISH_BASE_POLLS: usize = 14;
    const FRESH_PULL_GUARD_POLLS: usize = 1;
    const POST_PUBLISH_LOSS_LOOKUPS: usize = 3;
    const QUIET_FINISH_POLL_BOUND: usize =
        QUIET_FINISH_BASE_POLLS + FRESH_PULL_GUARD_POLLS + POST_PUBLISH_LOSS_LOOKUPS;
    eprintln!("finish_quiet polls={polls}");
    assert!(published, "the quiet finish publishes within its bound");
    assert!(
        saw_stop_ready,
        "the quiet finish still takes the empty stop shortcut"
    );
    assert_eq!(
        polls, QUIET_FINISH_POLL_BOUND,
        "the quiet finish costs its base polls, one guard pull and one \
         pass per post-publish loss lookup"
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
    assert_eq!(
        fixture.reduced(),
        [2],
        "the quiet finish publishes no new effects"
    );
    assert!(fixture.scene.real.lane.is_finished());
}

/// F2: a disclosing collected stop must reach the namespace ledger
/// through the stop-union take+drain composition. The armed stop
/// quadrant (one identity plus snapshots) unions into the staged
/// batch at `merge_collected_stop_report`, and the take+drain moves
/// exactly that contribution into the ledger: without it the stop
/// disclosure would strand in the staged batch.
#[test]
fn joint_collected_stop_report_drains_stop_disclosures_into_the_ledger() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};
    use crate::inventory_semantics::JointServiceProgress;
    use p11scope_ebpf_common::ImageIdentity;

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
    // Arm the disclosing stop: one tainted identity plus snapshots.
    {
        let armed = fixture.finish.as_mut().expect("finish fixture enabled");
        armed.stop_disclosures = vec![ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 0x51,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(1)],
        }];
        armed.stop_snapshots = (6, 1);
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
    assert!(
        armed.stop_disclosures.is_empty(),
        "the armed quadrant must fire into the stop report"
    );
    // The stop's contribution lands in the ledger, not stranded.
    let coordinator = &fixture.scene.real.scene.coordinator;
    let projected = coordinator
        .reload_not_excluded_evidence()
        .expect("the stop disclosure must reach the ledger");
    assert_eq!(projected.continued_across_global, 6);
    assert_eq!(projected.joined_across_global, 1);
    assert_eq!(
        projected.identities.len(),
        1,
        "exactly the stop identity: {:?}",
        projected.identities
    );
    assert_eq!(projected.identities[0].file_slot, 3);
    assert_eq!(projected.identities[0].ids, vec![1]);
    // A fresh ledger absorbs one identity: no shed gap fires. The
    // finish published, so committed gaps (not pre-commit staged ones)
    // carry the disclosure.
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "reload disclosure identities shed"),
        "no shed on a fresh ledger: {gaps:?}"
    );
}

/// Take-shed half of the stop-union composition: an armed stop report
/// carrying shed interests unions into the staged batch, and the
/// take+drain records exactly that contribution as the typed gap.
/// Without the stop-site drain the count would strand in the batch.
#[test]
fn joint_collected_stop_report_records_stop_take_shed_as_gap() {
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
    // Arm the shedding stop: two shed interests, nothing else.
    {
        let armed = fixture.finish.as_mut().expect("finish fixture enabled");
        armed.stop_take_shed = 2;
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
        armed.stop_take_shed, 0,
        "the armed shed must fire into the stop report"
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
            .contains("2 refresh interests refused at the take boundary"),
        "the row names the stop count: {}",
        shed[0].reason
    );
}
