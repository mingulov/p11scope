
/// Late-terminal twin, sibling-shape variant: A holds a `C_SignInit`
/// call open across scoped recovery while the healthy sibling holds
/// a neutral shape. Like the spared twin (which differs by B's shape
/// alone), no taint lands: operation Inits are excuse-eligible
/// (`Access`, like the neutral set), so a wiped Init excuses at
/// ingest — and here the BEGIN is spared and matches into the same
/// disclosed below-fence deferral. Pins that the sibling's shape does
/// not change A's fate.
#[test]
fn watchdog_spared_late_terminal_ignores_the_sibling_shape() {
    const ROW: &str = "taint unclaimed terminal";
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let pid = std::process::id();
    // A holds a NON-NEUTRAL call open; B completes a DIFFERENT shape
    // behind it, so nothing healthy claims A's shape at the wipe.
    let (begin_a, end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignUpdate", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.published_labeled("watchdog-taint2-prefix", None);
    let tainted = |fixture: &MachineScene, image: (u64, u64)| -> bool {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test(image)
    };
    assert!(
        !tainted(&fixture, (71, 0)),
        "{ROW}: the prefix taints nothing"
    );
    fixture.scene.push(pid, 0, "C_SignInit", 5);
    fixture.scene.push(pid, 0, "C_SignUpdate", 6);
    fixture.scene.push(pid, 0, "C_SignFinal", 7);
    watchdog_drive_to_applied(&mut fixture);
    let stuck = watchdog_feed_states(&fixture, 0);
    assert_eq!(stuck.len(), 1, "{ROW}: one stuck incarnation");
    let (stuck_staged, stuck_disposed) = (stuck[0].1.1, stuck[0].1.6);
    assert!(
        stuck_staged > 0,
        "{ROW}: the stuck quantum stages its calls before recovery"
    );
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1),
        Err(SemanticRefusal::Unavailable),
        "{ROW}: the transient refusal latches"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(true),
        "{ROW}: the applied quantum re-arms as published"
    );
    let stuck = watchdog_feed_states(&fixture, 0);
    assert_eq!(stuck[0].1.1, 0, "{ROW}: the stuck feed empties");
    assert_eq!(
        stuck[0].1.6 - stuck_disposed,
        stuck_staged as u64,
        "{ROW}: the stuck loss counts exactly its staged depth"
    );
    assert!(
        !tainted(&fixture, (71, 0)),
        "{ROW}: recovery taints nothing"
    );
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(held.len(), 1, "{ROW}: one held incarnation");
    assert_eq!(held[0].1.1, 1, "{ROW}: the held call stays staged");
    let held_reduced_post_rearm = held[0].1.2;
    let held_disposed_post_rearm = held[0].1.6;
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "{ROW}: the recovered lane accepts the next commit"
    );
    fixture.published_labeled("watchdog-taint2-void", None);
    let voids: Vec<String> = watchdog_scope_gaps(&fixture)
        .into_iter()
        .filter(|(_, reason)| reason.contains("joint_void_"))
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        !voids.is_empty(),
        "{ROW}: the Idle void ran and named its loss"
    );
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(held.len(), 1, "{ROW}: one held incarnation at the void");
    assert_eq!(held[0].1.1, 0, "{ROW}: the held sibling seals at the void");
    assert_eq!(
        held[0].1.2 - held_reduced_post_rearm,
        1,
        "{ROW}: the sibling seals exactly its held call"
    );
    assert_eq!(
        held[0].1.6, held_disposed_post_rearm,
        "{ROW}: the sibling disposes nothing"
    );
    // Baselines before the late terminal lands.
    let stuck_pre = watchdog_feed_states(&fixture, 0);
    assert_eq!(
        stuck_pre.len(),
        1,
        "{ROW}: one stuck incarnation pre-terminal"
    );
    let stuck_pre = stuck_pre[0].1;
    let sibling_pre = watchdog_feed_states(&fixture, 1)[0].1;
    let gaps_pre: Vec<(String, String)> = watchdog_scope_gaps(&fixture);
    fixture.scene.drain.source_mut().push_record(end_a.to_vec());
    fixture.published_labeled("watchdog-taint2-terminal", None);
    assert!(
        !tainted(&fixture, (71, 0)),
        "{ROW}: the sibling's shape changes nothing: no taint lands"
    );
    let stuck_post = watchdog_feed_states(&fixture, 0);
    assert_eq!(
        stuck_post.len(),
        1,
        "{ROW}: one stuck incarnation post-terminal"
    );
    let stuck_post = stuck_post[0].1;
    assert_eq!(
        (stuck_post.1, stuck_post.2, stuck_post.3, stuck_post.6),
        (stuck_pre.1, stuck_pre.2, stuck_pre.3, stuck_pre.6),
        "{ROW}: the deferred completion moves no stuck counter"
    );
    let gaps_post: Vec<(String, String)> = watchdog_scope_gaps(&fixture);
    assert!(
        !gaps_pre
            .iter()
            .any(|(_, pre)| pre.contains("joint_resume_deferred_below_fence")),
        "{ROW}: no deferral before the terminal: {gaps_pre:?}"
    );
    assert!(
        gaps_post
            .iter()
            .any(|(_, post)| post.contains("joint_resume_deferred_below_fence")),
        "{ROW}: the terminal names its below-fence deferral: {gaps_post:?}"
    );
    let sibling_post = watchdog_feed_states(&fixture, 1);
    assert_eq!(
        sibling_post.len(),
        1,
        "{ROW}: one sibling incarnation post-terminal"
    );
    let sibling_post = sibling_post[0].1;
    assert_eq!(
        (
            sibling_post.1,
            sibling_post.2,
            sibling_post.3,
            sibling_post.6
        ),
        (sibling_pre.1, sibling_pre.2, sibling_pre.3, sibling_pre.6),
        "{ROW}: the sealed sibling moves no counter past the terminal"
    );
    assert!(
        fixture.machine.disposition_reason().is_none(),
        "{ROW}: the lane never latches"
    );
}

/// Audit twin: the recovery past a re-arm audits again without an
/// audit refusal. The latched quantum's audit passed before the native
/// refusal, the re-arm notes itself, and the recovery quantum audits
/// once more; native refusals never count as audit refusals.
#[test]
fn joint_rearm_recovery_audits_twice_without_audit_refusals() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    let base = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_audit_subject_diagnosis();
    fixture.refuse_at_audited(5);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the transient refusal re-arms"
    );
    fixture.scene.push(pid, 0, "C_SignInit", 6);
    fixture.scene.push(pid, 0, "C_SignUpdate", 7);
    fixture.assert_recovers("after marks", 8);
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_audit_subject_diagnosis();
    assert_eq!(
        diagnosis.audits - base.audits,
        2,
        "the latched and the recovery quantum each audit once"
    );
    assert_eq!(
        (
            diagnosis.refusals_before_first_rearm - base.refusals_before_first_rearm,
            diagnosis.refusals_after_first_rearm - base.refusals_after_first_rearm,
        ),
        (0, 0),
        "native refusals are not audit refusals"
    );
}

/// Marks twin: birth staging with disposition marks its subjects and
/// counts every mark. Each staged birth call commits exactly one mark.
#[test]
fn joint_birth_staging_with_disposition_counts_subject_marks() {
    let (mut scene, mut ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let base = scene
        .real
        .scene
        .coordinator
        .joint_audit_subject_diagnosis()
        .marks;
    let mut staged = 0;
    while scene
        .real
        .scene
        .coordinator
        .stage_next_prepared_admission_with_disposition(&scene.producers, &mut ingested)
        .unwrap()
    {
        staged += 1;
    }
    assert!(staged > 0, "staging ran");
    assert!(
        scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&scene.real.lane)
    );
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_audit_subject_diagnosis()
            .marks
            - base,
        staged,
        "every staged birth call marks exactly once"
    );
}

/// Reason twin: only the transient `Unavailable` re-arms. A permanent
/// refusal at the same phase with the same retained frame keeps the
/// latch; the driver holds the lane and names the stop as before.
#[test]
fn joint_machine_non_unavailable_refusal_keeps_the_latch() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.refuse_at_audited_with(
        SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::JointDomain),
        2,
    );
    assert_eq!(
        fixture.rearm("semantic_attachment_refused"),
        None,
        "a non-transient refusal never re-arms"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::NotTransient),
        "the stop names the permanent refusal"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::JointDomain
        )),
        "the latch stands for the hold"
    );
    assert!(fixture.machine.begin_commit(false).is_err());
    assert!(
        !fixture
            .all_gap_subjects()
            .iter()
            .any(|seen| seen == QUANTUM_ABANDONED),
        "no re-arm is named"
    );
}

/// Finish twin: a latch at Audited with any finish state (a begun
/// finish, a finish original, or a finish no-progress trip) keeps the
/// latch; the re-arm is a running-lane recovery only.
#[test]
fn joint_machine_finish_state_refusal_keeps_the_latch() {
    for pose in 0..3 {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        fixture.refuse_at_audited(2);
        match pose {
            0 => fixture.machine.pose_finish_for_test(),
            1 => fixture.machine.pose_finish_original_for_test(),
            2 => fixture.machine.pose_finish_no_progress_trip_for_test(),
            _ => unreachable!("three finish poses"),
        }
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            None,
            "finish pose {pose} keeps the latch"
        );
        assert_eq!(
            fixture.machine.rearm_refusal_for_test(),
            Some(if pose == 2 {
                crate::inventory_semantics::RunningRearmRefusal::WatchdogTripped
            } else {
                crate::inventory_semantics::RunningRearmRefusal::FinishActive
            }),
            "finish pose {pose} names its stop cause"
        );
        assert_eq!(
            fixture.machine.disposition_reason(),
            Some(SemanticRefusal::Unavailable),
            "finish pose {pose} stands for the hold"
        );
        assert!(
            fixture.scene.real.scene.coordinator.publication_pending(),
            "finish pose {pose} leaves the publication for the hold's own abandon"
        );
        assert!(
            !fixture
                .all_gap_subjects()
                .iter()
                .any(|seen| seen == QUANTUM_ABANDONED),
            "finish pose {pose} names no re-arm"
        );
    }
}

/// Bound-demand twin: the refused quantum may carry the bound commit
/// demand (the production soak shape, where a publication stood
/// mid-commit). The re-arm reports `Some(true)` — the abandon
/// published the demand's physical work — clears the demand, and the
/// next commit begins and publishes cleanly at the real seam.
#[test]
fn joint_machine_bound_demand_refusal_rearms_as_published() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let reduced = fixture.reduced_for(0);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.machine.begin_commit(true).unwrap();
    fixture.reach_phase("Audited");
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().1,
        "Bound",
        "the commit demand is bound before the refusal"
    );
    // Applied quantum (the fenced void replays staged history): drive
    // to applied, then refuse.
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => break,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the replayed quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed native refusal latches the running machine"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the refused quantum's publication stands before the re-arm"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(true),
        "a bound demand re-arms as published"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the latch clears"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().1,
        "None",
        "the bound demand is cleared"
    );
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon disposed the refused quantum's publication"
    );
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let disposed_before_recovery = fixture.disposed_total();
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 3);
    fixture.published_labeled("after bound re-arm", None);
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
    // The fenced void replays post-re-arm staging as fallback
    // (Fallback, not HistoryLoss): `reduced` rises by the recovery
    // call while disposed history stays put.
    assert_eq!(
        fixture.reduced_for(0),
        reduced + 1,
        "the fenced void replays the recovery call across the re-arm"
    );
    assert_eq!(
        fixture.disposed_total() - disposed_before_recovery,
        0,
        "replay disposes nothing"
    );
}

/// Post-apply twin: the transient may strike after the registry
/// publication applied but before its consumers published. The re-arm
/// abandons the applied-but-unfinished publication and the next
/// quantum publishes anew, never replaying the failed one.
#[test]
fn joint_machine_post_apply_refusal_rearms_and_next_quantum_publishes() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.assert_no_staged_calls("the prime publish");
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
    let baseline_returns = api_returns(&fixture);
    let reduced = fixture.reduced_for(0);
    let disposed_prime = fixture.disposed_total();
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.machine.begin_commit(true).unwrap();
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(
        applied,
        "the seal takes more than one poll to publish its consumers"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the unfinished publication still pends"
    );
    // Post-apply transient: the busy-host whole-quantum native refusal.
    // (A no-progress trip never re-arms on this lane, so the
    // wedge-plus-trip recipe does not apply here.)
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1),
        Err(SemanticRefusal::Unavailable),
        "the post-apply refusal latches"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    // The refused quantum's staged, unreduced calls stand before the
    // drain; nothing disposes between the prime publish and the
    // re-arm, so the drain owns the whole delta below.
    let staged_before = fixture.staged_total();
    assert!(
        staged_before > 0,
        "the refused quantum stages its calls before the re-arm"
    );
    let disposed_before = fixture.disposed_total();
    assert_eq!(
        disposed_before, disposed_prime,
        "nothing disposes between the prime publish and the re-arm"
    );
    let unknown_before = fixture.unknown_terminals();
    let preparations = fixture.native.preparations.len();
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(true),
        "the applied quantum re-arms as published"
    );
    // The discard counts every staged call as disposed history with
    // no per-head preservation work; staging stands empty only after
    // that counted bulk discard, and the named gap counts the stuck
    // session's loss exactly.
    let staged_after = fixture.staged_total();
    assert_eq!(
        staged_after, 0,
        "the discard empties staging after its counted disposal"
    );
    assert_eq!(
        fixture.disposed_total() - disposed_before,
        staged_before as u64,
        "disposed history rises by exactly the staged depth"
    );
    // The abandoned Init/Update/Final discards with no per-head
    // completions: bulk discard preserves nothing at any depth.
    let unknown_after = fixture.unknown_terminals();
    assert_eq!(
        (
            unknown_after[0] - unknown_before[0],
            unknown_after[1] - unknown_before[1],
            unknown_after[2] - unknown_before[2],
            unknown_after[3] - unknown_before[3],
        ),
        (0, 0, 0, 0),
        "bulk discard preserves no per-head completions"
    );
    let reasons = watchdog_rearm_gap_reasons(&fixture);
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("3 assigned calls at 1 provider instances were discarded")),
        "the re-arm gap counts the discarded calls: {reasons:?}"
    );
    let named = watchdog_named_losses(&fixture);
    assert_eq!(
        named,
        [(3, "the commit that held them was given up")]
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the latch clears"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon disposed the applied publication"
    );
    // Recovery: the next quantum publishes past the abandoned applied
    // work, preparing anew instead of replaying it.
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let reduced_at_rearm = fixture.reduced_for(0);
    let disposed_before_recovery = fixture.disposed_total();
    fixture.scene.push(pid, 0, "C_CreateObject", 5);
    fixture.published_labeled("post-apply recovery", None);
    fixture.assert_no_staged_calls("the post-apply recovery publish");
    assert!(
        fixture.machine.disposition_reason().is_none(),
        "the recovered lane never latches"
    );
    assert!(
        fixture.native.preparations.len() > preparations,
        "the recovered quantum prepares anew, not a replay"
    );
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
    // The fenced void replays post-re-arm staging as fallback
    // (Fallback, not HistoryLoss): `reduced` rises by the recovery
    // call past the re-arm while disposed history stays put.
    assert_eq!(
        fixture.reduced_for(0),
        reduced_at_rearm + 1,
        "the fenced void replays the recovery call after the re-arm"
    );
    assert_eq!(
        fixture.disposed_total() - disposed_before_recovery,
        0,
        "replay disposes nothing"
    );
    assert_eq!(
        api_returns(&fixture),
        baseline_returns + 4,
        "S1 observes every call including the abandoned three (discard affects rows, not observation)"
    );
    assert_eq!(
        fixture.reduced_for(0) - reduced + (fixture.disposed_total() - disposed_prime),
        api_returns(&fixture) - baseline_returns,
        "reduced and disposed calls cover every call across the re-arm"
    );
    let subjects = fixture.all_gap_subjects();
    assert!(
        subjects
            .iter()
            .any(|seen| seen == "Joint key operations unavailable; retained S1"),
        "the void of the keys open across the abandoned quantum is named: {subjects:?}"
    );
}

/// The process ends, and its last calls are published after its provider
/// instance was retired: they are counted, but their key details are gone.
/// The report says so, for this process, and the commit does not get stuck.
#[test]
fn calls_published_after_their_process_retired_are_named() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let caller = coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .expect("the primed instance")
        .caller;
    coordinator
        .registry_mut()
        .retire_caller(caller, "process exited".into(), 0);
    fixture.machine.begin_commit(true).unwrap();
    let mut published = false;
    for _ in 0..2_000 {
        match fixture.service(64) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the commit must not refuse: {reason:?}"),
        }
    }
    let named = watchdog_named_losses(&fixture);
    assert!(
        published,
        "stuck in {:?}; {named:?}; {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
        watchdog_scope_gaps(&fixture)
    );
    assert_eq!(
        named,
        [(3, "their provider instance was already retired")]
    );
    // The row has the process, once, however the capture ends, also when
    // the record of the process is gone by then.
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator
        .registry_mut()
        .keep_pid_of_folded_caller(caller, 4711);
    assert!(coordinator.disclose_settled_aggregates_for_final());
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .expect("the rows commit");
    let rows: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == crate::discovery::caller_registry::CALLS_WITHOUT_DETAILS_SUBJECT
        })
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].caller, rows[0].pid), (Some(caller), Some(4711)));
    assert!(rows[0].reason.starts_with("3 calls: "), "{rows:?}");
}

/// The current state of a process cannot be read in time for its calls: they
/// lose their key details, by name. One read that succeeds saves them.
#[test]
fn calls_whose_process_cannot_be_checked_in_time_are_named() {
    use crate::inventory_semantics::JointServiceProgress;
    for (cut_reads, named) in [(3, 0), (usize::MAX, 1)] {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        let pid = std::process::id();
        fixture.scene.push(pid, 0, "C_SignInit", 2);
        let h0 = fixture.scene.real.h0.clone();
        h0.0.borrow_mut().io.script.late_receipt_reads = cut_reads;
        fixture.machine.begin_commit(true).unwrap();
        let mut published = false;
        for _ in 0..2_000 {
            match fixture.service(64) {
                Ok(JointServiceProgress::Published) => {
                    published = true;
                    break;
                }
                Ok(JointServiceProgress::Pending) => {}
                Err(reason) => panic!("the commit must not refuse: {reason:?}"),
            }
        }
        assert!(published, "{cut_reads} cut reads");
        let losses = watchdog_named_losses(&fixture);
        assert_eq!(losses.len(), named, "{cut_reads} cut reads: {losses:?}");
        assert!(
            losses
                .iter()
                .all(|loss| loss.0 == 1 && loss.1.contains("cut short"))
        );
    }
}

/// Publish what is pending, service by service.
fn publish_all(fixture: &mut MachineScene) {
    fixture.machine.begin_commit(true).unwrap();
    serve_until_published(fixture);
}

fn serve_until_published(fixture: &mut MachineScene) {
    use crate::inventory_semantics::JointServiceProgress;
    for _ in 0..2_000 {
        match fixture.service(64) {
            Ok(JointServiceProgress::Published) => return,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the commit must not refuse: {reason:?}"),
        }
    }
    panic!(
        "stuck in {:?}; {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
        watchdog_scope_gaps(fixture)
    );
}

/// A call can lose its key details for two reasons at once: its process
/// could not be checked in time, and its instance is retired. It counts
/// once, for the first of them.
#[test]
fn a_call_with_two_causes_is_counted_once() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    for (function, at) in [("C_SignInit", 2), ("C_SignUpdate", 3), ("C_SignFinal", 4)] {
        fixture.scene.push(pid, 0, function, at);
    }
    let registry = fixture.scene.real.scene.coordinator.registry_mut();
    let caller = registry
        .instance_semantic_edges()
        .next()
        .expect("the primed instance")
        .caller;
    registry.retire_caller(caller, "process exited".into(), 0);
    let h0 = fixture.scene.real.h0.clone();
    h0.0.borrow_mut().io.script.late_receipt_reads = usize::MAX;
    publish_all(&mut fixture);
    assert_eq!(
        watchdog_named_losses(&fixture),
        [(3, "the check of the process for them was cut short")]
    );
}

/// The check of a new process is always cut short, so its birth is given
/// up. Its calls count once for that, not again for what follows from it.
#[test]
fn the_calls_of_a_birth_that_was_given_up_are_counted_once() {
    for retired in [false, true] {
        let mut fixture = MachineScene::new(1);
        let pid = std::process::id();
        for (function, at) in [("C_CreateObject", 1), ("C_SignInit", 2)] {
            fixture.scene.push(pid, 0, function, at);
        }
        let h0 = fixture.scene.real.h0.clone();
        fixture.machine.begin_commit(true).unwrap();
        fixture.reach_phase("Births");
        h0.0.borrow_mut().io.script.late_receipt_reads = usize::MAX;
        for _ in 0..2_000 {
            if fixture.machine.diagnostic_snapshot_for_test().0 != "Births" {
                break;
            }
            fixture.service(1).unwrap();
        }
        if retired {
            // Before the calls are applied.
            assert!(watchdog_named_losses(&fixture).is_empty());
            let coordinator = &mut fixture.scene.real.scene.coordinator;
            let caller = coordinator.adapter().live_id(pid).expect("it is known");
            coordinator
                .registry_mut()
                .retire_caller(caller, "process exited".into(), 0);
        }
        h0.0.borrow_mut().io.script.late_receipt_reads = 0;
        serve_until_published(&mut fixture);
        let losses = watchdog_named_losses(&fixture);
        assert_eq!(losses.len(), 1, "retired {retired}: {losses:?}");
        assert_eq!(losses[0].0, 2, "retired {retired}: {losses:?}");
        assert!(losses[0].1.contains("cut short too often"), "{losses:?}");
    }
}

/// Two processes cannot be read in time for their seals. One call of the
/// commit reads one of them and leaves the rest to the next call, so the
/// events that wait meanwhile are read; nothing is lost by that.
#[test]
fn a_commit_call_stops_at_the_time_for_reads() {
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 3);
    fixture.scene.push(pid, 1, "C_SignInit", 4);
    let h0 = fixture.scene.real.h0.clone();
    fixture.machine.begin_commit(true).unwrap();
    fixture.reach_phase("Audited");
    let slow = 6;
    h0.0.borrow_mut().io.script.late_receipt_reads = slow;
    let mut calls = 0;
    while h0.0.borrow().io.script.late_receipt_reads != 0 {
        let before = h0.0.borrow().io.script.late_receipt_reads;
        fixture.service(8_192).unwrap();
        let reads = before - h0.0.borrow().io.script.late_receipt_reads;
        assert!(reads <= 1, "{reads} reads in one call");
        calls += 1;
        assert!(calls < 100, "the reads never come");
    }
    assert!(calls >= slow);
    serve_until_published(&mut fixture);
    assert!(watchdog_named_losses(&fixture).is_empty());
}

/// The key history of a process ends while none of its calls wait. Its
/// later calls are counted without key details, and a row says so.
#[test]
fn calls_after_the_end_of_a_key_history_are_named() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    let h0 = fixture.scene.real.h0.clone();
    fixture.machine.begin_commit(true).unwrap();
    fixture.reach_phase("Audited");
    h0.0.borrow_mut().io.script.late_receipt_reads = usize::MAX;
    serve_until_published(&mut fixture);
    let before = watchdog_named_losses(&fixture);
    assert_eq!(before, [(1, "the proof of their key history failed")]);
    h0.0.borrow_mut().io.script.late_receipt_reads = 0;
    for (function, at) in [("C_SignUpdate", 3), ("C_SignFinal", 4)] {
        fixture.scene.push(pid, 0, function, at);
    }
    // The first commit may have asked for the next one itself.
    let _ = fixture.machine.begin_commit(true);
    serve_until_published(&mut fixture);
    assert_eq!(
        watchdog_named_losses(&fixture),
        [
            (1, "the proof of their key history failed"),
            (2, "the key history of their process had already ended"),
        ]
    );
}
