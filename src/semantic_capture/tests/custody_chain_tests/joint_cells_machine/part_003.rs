
/// The live R16 cell-1 case: a published q1 (H8-absent S1-only batch,
/// every birth refused, zero Joint feeds) followed by an empty q2 with
/// Requested demand (the fixture is quiet, the cell still begins a
/// commit). The empty follow-up must publish (or refuse loudly), never
/// wedge in Audited/Bound with Pending forever.
#[test]
fn joint_machine_empty_followup_transaction_publishes() {
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let pid = std::process::id();
    for seq in 1..=8u64 {
        push_bare_call(&mut scene, pid, "C_SignInit", seq);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("empty-followup-q1", None);
    let revision_q1 = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let JointCommitProgress::Published(_) = scene.poll_commit(0).unwrap() else {
        panic!("q1 publishes exactly once");
    };
    assert_eq!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision_q1,
        "the poll takes the q1 receipt without a second publication"
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "zero Joint feeds, like live"
    );
    // The live q2: nothing new in the drain, engine unchanged, but the
    // cell begins a commit anyway.
    assert_eq!(scene.scene.drain.source_mut().remaining(), 0);
    scene.machine.begin_commit(false).unwrap();
    scene.published_labeled("empty-followup-q2", None);
    assert_eq!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision_q1 + 1,
        "the empty follow-up publishes exactly one more revision"
    );
}

/// The live R16 cell-1 drive, faithfully: q1 publishes B's completed
/// calls plus A's SignInit while A's Sign is still held (no row for
/// it yet); the cell idles the machine three times (fresh polls, empty
/// drain); then A's END lands and the cell begins q2. q2 must collect
/// the landed END and publish exactly once more, never strand the row
/// and never wedge in Audited/Bound.
#[test]
fn joint_machine_followup_collects_row_landed_after_idle_poll() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let pid = std::process::id();
    for seq in 1..=8u64 {
        push_bare_call(&mut scene, pid, "C_SignInit", seq);
    }
    push_bare_call(&mut scene, pid, "C_SignInit", 9);
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("landed-after-idle-q1", None);
    let JointCommitProgress::Published(_) = scene.poll_commit(0).unwrap() else {
        panic!("q1 publishes exactly once");
    };
    let revision_q1 = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    assert_eq!(scene.scene.drain.source_mut().remaining(), 0);
    // The cell's three idle services: fresh polls against an empty
    // drain, publishing nothing.
    for _ in 0..3 {
        let progress = scene.service(1024).unwrap();
        assert_eq!(progress, JointServiceProgress::Pending);
    }
    assert_eq!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision_q1,
        "idle service publishes nothing"
    );
    assert_eq!(phase_of(&scene), "Collecting");
    // A's END lands after the last idle poll, then the cell begins q2.
    push_bare_call(&mut scene, pid, "C_SignFinal", 10);
    // A commit nobody began never publishes, however often it is polled:
    // the driver must begin one on every lane it seats.
    for _ in 0..50 {
        assert!(matches!(
            scene.poll_commit(1024).unwrap(),
            JointCommitProgress::Pending
        ));
    }
    scene.machine.begin_commit(false).unwrap();
    let mut published = None;
    for _ in 0..600 {
        let progress = scene.service(1024).unwrap();
        if matches!(progress, JointServiceProgress::Published) {
            published = Some(());
            break;
        }
        if matches!(
            scene.poll_commit(1024).unwrap(),
            JointCommitProgress::Published(_)
        ) {
            published = Some(());
            break;
        }
    }
    assert!(
        published.is_some(),
        "q2 publishes within its bound; stuck at snapshot={:?} audit={:?}",
        scene.machine.diagnostic_snapshot_for_test(),
        scene.machine.diagnostic_audit_for_test(),
    );
    assert_eq!(
        scene.scene.drain.source_mut().remaining(),
        0,
        "q2 collects the row that landed before its begin"
    );
    assert_eq!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        revision_q1 + 1,
        "q2 publishes exactly one more revision"
    );
}

/// One bare CALL row on `file` (an ordinary record without a journal
/// BEGIN/END).
fn push_bare_call_on(scene: &mut MachineScene, pid: u32, file: u32, name: &str, seq: u64) {
    use p11scope_ebpf_common::object_journal::JournalRecord;
    let descriptors = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let (_, end) = scene.scene.encoded(pid, file, name, seq);
    let payload =
        match p11scope_ebpf_common::object_journal::decode_journal_record(&end, &descriptors) {
            Some(JournalRecord::End(end)) => end.payload_base(),
            other => panic!("the shaped END decodes: {other:?}"),
        };
    scene
        .scene
        .drain
        .source_mut()
        .push_record(crate::events::record_bytes(&payload));
}

/// Two observed births in one batch, one refused natively (its only call
/// is the fixture's unmarked `C_GetSessionInfo`). Every New candidate
/// installs a Joint feed or names its refusal: disclosing one refusal must
/// not cost the sibling its birth. Both orders run, because the births
/// are decided in descending receipt order and only a disclosure that
/// precedes the sibling's reservation can disturb it. The refused
/// provider makes no journaled call: the image-scoped fallback caused by
/// journaled S1Only calls belongs to the separate F2 regression. This
/// fixture isolates the sibling's birth decision.
fn two_births_one_refused(refused_file: u32) {
    let mut scene = MachineScene::with_initial_files(2, &[0, 1], true);
    let pid = std::process::id();
    let mut seq = 1u64;
    for file in 0..2u32 {
        if file == refused_file {
            // Proved irrelevant: an ordinary row, never a journal entry.
            push_bare_call_on(&mut scene, pid, file, "C_GetSessionInfo", seq);
            seq += 1;
            continue;
        }
        for name in ["C_SignInit", "C_SignInit"] {
            scene.scene.push(pid, file, name, seq);
            seq += 1;
        }
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("two-births-one-refused", None);
    let registry = scene.scene.real.scene.coordinator.registry();
    let refusals: Vec<&str> = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.as_str())
        .collect();
    assert_eq!(
        scene.native.birth_outcomes.len(),
        2,
        "both New candidates reach native observation: {:?} refusals {refusals:?}",
        scene.native.birth_outcomes
    );
    assert_eq!(
        refusals.len(),
        1,
        "only the refused birth is disclosed: {refusals:?}"
    );
    assert!(
        refusals[0].starts_with("joint_birth_native_"),
        "the refusal names its native cause: {refusals:?}"
    );
    assert_eq!(
        registry.joint_feeds(),
        1,
        "the sibling's birth installs its Joint feed"
    );
    // (Joint, API returns, reduced) per edge: the refused provider made
    // one call, the sibling two, so the Joint edge names the sibling.
    let mut edges: Vec<(bool, Option<u64>, u64)> = registry
        .instance_semantic_edges()
        .map(|record| {
            (
                record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
                record.api_returns,
                record.feed.reduced(),
            )
        })
        .collect();
    edges.sort();
    assert_eq!(
        edges,
        [(false, Some(1), 0), (true, Some(2), 2)],
        "the refused provider stays S1Only; the sibling is Joint and reduces both calls"
    );
}

#[test]
fn joint_machine_refused_first_file_birth_keeps_sibling_joint() {
    two_births_one_refused(0);
}

#[test]
fn joint_machine_refused_second_file_birth_keeps_sibling_joint() {
    two_births_one_refused(1);
}

/// The extra modeled call on the refused provider must not cost a different
/// incarnation its Joint feed. Real prepared proofs, rather than file/router
/// aliases, establish which subjects are distinct before birth or audit.
fn journaled_refusal_keeps_joint_sibling(refused_file: u32, unrelated_image: bool) {
    use crate::key_operation_projection::ObsStatus;

    let mut scene = if unrelated_image {
        MachineScene::with_initial_files(1, &[0], true)
    } else {
        MachineScene::with_initial_files(2, &[0, 1], true)
    };
    let refused_pid = std::process::id();
    let child = unrelated_image.then(OwnedStoppedChild::new);
    let healthy_pid = if let Some(child) = &child {
        // Mirror the machine's initial physical setup: retain the actual
        // pidfd and mapping, then let the collected original bind H3. A
        // legacy pre-bind would scan New before these calls arrive.
        let caller = scene.scene.real.scene.admit(child.id(), 50);
        let (module, path) = &scene.scene.real.modules[0];
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .note_mapping(
                caller,
                child.id(),
                ModuleInfo {
                    path: path.clone(),
                    key: module.clone(),
                    double_loaded: false,
                    build_id: None,
                    identity_source: Some("held-provider".into()),
                    admission: AdmissionState::Admitted,
                    admission_class: Some("exact".into()),
                    admission_endpoints: Some(5),
                    admission_reasons: Vec::new(),
                },
                60,
            );
        scene
            .scene
            .real
            .scene
            .coordinator
            .commit_batch(false)
            .unwrap();
        let candidate = scene
            .scene
            .real
            .scene
            .coordinator
            .prepare_legacy_semantic_candidate(caller, scene.scene.real.lane.domain())
            .unwrap();
        scene.scene.real.h0.0.borrow_mut().io.targets.insert(
            child.id(),
            (
                candidate.pin(),
                ImageIdentity {
                    task_cookie: 73,
                    exec_id: 0,
                },
            ),
        );
        drop(candidate);
        child.id()
    } else {
        refused_pid
    };
    let mut sequence = 1;
    for subject in 0..2 {
        let file = if unrelated_image { 0 } else { subject };
        let pid = if subject == refused_file {
            refused_pid
        } else {
            healthy_pid
        };
        if subject == refused_file {
            // This original makes the native birth observation refuse.
            push_bare_call_on(&mut scene, pid, file, "C_GetSessionInfo", sequence);
        } else {
            scene.scene.push(pid, file, "C_SignInit", sequence);
        }
        sequence += 1;
        // Unlike the prerequisite twin, the refused provider has its own
        // genuine BEGIN/END and admitted affecting call in this frame.
        scene.scene.push(pid, file, "C_SignInit", sequence);
        sequence += 1;
    }
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Births"]);
    let coordinator = &scene.scene.real.scene.coordinator;
    let prepared = coordinator.prepared_semantic_batch().unwrap();
    let inputs = prepared.admissions().cloned().collect::<Vec<_>>();
    let proofs = prepared
        .claims()
        .map(|(_, proof)| (*proof).expect("all four original admissions have genuine claims"))
        .collect::<Vec<_>>();
    assert_eq!((inputs.len(), proofs.len()), (4, 4));
    for (input, proof) in inputs.iter().zip(&proofs) {
        assert!(proof.matches_admitted(input));
        assert_eq!(
            input.journal_binding().0,
            scene.scene.producers.native_domain()
        );
    }
    assert_eq!(proofs[0], proofs[1]);
    assert_eq!(proofs[2], proofs[3]);
    assert_ne!(
        proofs[0], proofs[2],
        "actual admitted incarnation keys differ"
    );
    assert_eq!(
        inputs[0].journal_binding().1 == inputs[2].journal_binding().1,
        !unrelated_image,
        "the control changes the actual process image, not a router label"
    );
    reach_any(&mut scene, &["Staging"]);
    let coordinator = &scene.scene.real.scene.coordinator;
    let refused_proof = proofs[(refused_file * 2) as usize];
    eprintln!(
        "journaled_refusal pre_audit refused_file={refused_file} unrelated_image={unrelated_image} \
         births={:?} refusals={:?} remaining_current={:?}",
        scene.native.birth_outcomes,
        staged_birth_refusals(coordinator),
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .map(|receipt| (receipt.image(), receipt.birth_quantum().is_some()))
            .collect::<Vec<_>>(),
    );
    for input in &inputs {
        assert_eq!(
            coordinator.registry().admitted_feed_is_s1only(input),
            refused_proof.matches_admitted(input),
            "only the genuinely refused incarnation lacks its original grant"
        );
    }
    let mut decisions = scene
        .native
        .birth_outcomes
        .iter()
        .map(|(file, result)| (*file, result.as_ref().err().copied()))
        .collect::<Vec<_>>();
    decisions.sort_by_key(|(file, _)| *file);
    if unrelated_image {
        assert_eq!(decisions.len(), 2);
        assert!(decisions.iter().all(|(file, _)| *file == 0));
        assert_eq!(
            decisions
                .iter()
                .filter(|(_, refusal)| *refusal == Some(BirthObservationRefusal::MarkerNotReady))
                .count(),
            1,
            "the other real image uses the same physical provider without sharing its incarnation"
        );
        assert_eq!(
            decisions
                .iter()
                .filter(|(_, refusal)| refusal.is_none())
                .count(),
            1
        );
    } else {
        assert_eq!(
            decisions,
            (0..2)
                .map(|file| {
                    (
                        file,
                        (file == refused_file).then_some(BirthObservationRefusal::MarkerNotReady),
                    )
                })
                .collect::<Vec<_>>(),
            "both original births are decided before any refusal fanout"
        );
    }
    reach_any(&mut scene, &["Audited"]);
    let audit = scene.machine.diagnostic_audit_for_test();
    scene.published_labeled("journaled-refused-sibling", None);
    let registry = scene.scene.real.scene.coordinator.registry();
    let mut counts = registry
        .instance_semantic_edges()
        .map(|record| record.api_returns)
        .collect::<Vec<_>>();
    counts.sort();
    assert_eq!(
        counts,
        [Some(2), Some(2)],
        "all four original API returns survive"
    );
    let refusals = registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.as_str())
        .collect::<Vec<_>>();
    assert_eq!(refusals, ["joint_birth_native_MarkerNotReady"]);
    assert_eq!(
        scene.native.birth_outcomes.len(),
        2,
        "no repeated birth read"
    );
    let observations = registry.joint_observations(registry.published_revision());
    eprintln!(
        "journaled_refusal refused_file={refused_file} unrelated_image={unrelated_image} \
         decisions={decisions:?} audit={audit:?} feeds={} counts={counts:?} observation={:?}/{}",
        registry.joint_feeds(),
        observations.status,
        observations.reason,
    );
    assert_eq!(
        (
            registry.joint_feeds(),
            observations.status,
            observations.reason
        ),
        (1, ObsStatus::Populated, "none"),
        "a different admitted incarnation retains its healthy Joint observations"
    );
}

#[test]
fn joint_machine_journaled_refused_first_file_keeps_sibling_joint() {
    journaled_refusal_keeps_joint_sibling(0, false);
}

#[test]
fn joint_machine_journaled_refused_second_file_keeps_sibling_joint() {
    journaled_refusal_keeps_joint_sibling(1, false);
}

#[test]
fn joint_machine_journaled_refusal_keeps_unrelated_image_joint() {
    journaled_refusal_keeps_joint_sibling(0, true);
}

/// A live Joint key is structurally excluded from the S1Only marking gate.
/// Its own failed fresh native read still falls back. Once S1Only, later
/// admitted originals can name that exact retained key and take the real
/// S1Only-subject path without ever reactivating its Joint history.
#[test]
fn joint_machine_same_incarnation_native_refusal_retains_s1_history() {
    use crate::key_operation_projection::ObsStatus;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::JournalGap;

    let mut scene = MachineScene::with_initial_files(1, &[0], false);
    let pid = std::process::id();
    for sequence in [1, 2] {
        scene.scene.push(pid, 0, "C_SignInit", sequence);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("same-incarnation-initial-birth", None);
    assert!(matches!(
        scene.poll_commit(0).unwrap(),
        JointCommitProgress::Published(_)
    ));
    let targets = scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 1);
    let target = targets[0];
    let proof = target.bootstrap().proof();
    assert_eq!(scene.native.birth_outcomes.len(), 1);
    assert!(scene.native.birth_outcomes[0].1.is_ok());

    for sequence in [3, 4] {
        scene.scene.push(pid, 0, "C_SignInit", sequence);
    }
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Births"]);
    let coordinator = &scene.scene.real.scene.coordinator;
    let prepared = coordinator.prepared_semantic_batch().unwrap();
    assert_eq!(prepared.admissions().count(), 2);
    for input in prepared.admissions() {
        assert!(proof.matches_admitted(input));
        assert!(input.joint_resource_origin().is_some());
        assert!(
            !coordinator.registry().admitted_feed_is_s1only(input),
            "the exact still-Joint incarnation cannot enter S1Only disposition"
        );
    }
    for (_, claim) in prepared.claims() {
        assert_eq!(*claim, Ok(proof), "same actual retained key and era");
    }
    let generation = scene.scene.attached.as_ref().unwrap().generation();
    let (row, control, _) = scene
        .native
        .publisher
        .publish_stamped(&["0", "0", "0", "0", "1"], generation);
    assert!(
        scene
            .native
            .rows
            .insert(
                target.bootstrap().domain(),
                vec![NativeBirthRows { row, control }]
            )
            .is_some(),
        "replace only the selected incarnation's real native read leaf"
    );
    scene.published_labeled("same-incarnation-native-read-refusal", None);
    assert!(matches!(
        scene.poll_commit(0).unwrap(),
        JointCommitProgress::Published(_)
    ));
    let registry = scene.scene.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 0);
    assert_eq!(
        registry.feed_mode_for_test(target.id()),
        Some(FeedMode::S1Only)
    );
    let observations = registry.joint_observations(registry.published_revision());
    eprintln!(
        "same_incarnation native_read_refusal observation={:?}/{}",
        observations.status, observations.reason
    );
    // The refused segment's retained history publishes as partial,
    // never a whole-section ending.
    assert_eq!(observations.status, ObsStatus::Partial);

    for sequence in [5, 6] {
        scene.scene.push(pid, 0, "C_SignInit", sequence);
    }
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Births"]);
    let coordinator = &scene.scene.real.scene.coordinator;
    let prepared = coordinator.prepared_semantic_batch().unwrap();
    assert_eq!(prepared.admissions().count(), 2);
    for input in prepared.admissions() {
        assert!(
            proof.matches_admitted(input),
            "actual same-key S1Only original"
        );
        assert!(input.joint_resource_origin().is_some());
        assert!(coordinator.registry().admitted_feed_is_s1only(input));
    }
    reach_any(&mut scene, &["Audited"]);
    let audit = scene.machine.diagnostic_audit_for_test().unwrap();
    assert_eq!(audit.0, Some(JournalGap::DomainTainted));
    scene.published_labeled("same-incarnation-s1only-history", None);
    assert!(matches!(
        scene.poll_commit(0).unwrap(),
        JointCommitProgress::Published(_)
    ));
    let coordinator = &scene.scene.real.scene.coordinator;
    let registry = coordinator.registry();
    let history = registry.joint_history_targets().collect::<Vec<_>>();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].0.id(), target.id());
    assert!(history[0].0.bootstrap() == target.bootstrap());
    assert_eq!(history[0].1, FeedMode::S1Only);
    let records = registry.instance_semantic_edges().collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].api_returns, Some(6));
    assert_eq!(registry.joint_feeds(), 0);
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof)
    );
    let observations = registry.joint_observations(registry.published_revision());
    eprintln!(
        "same_incarnation s1only_subject audit={audit:?} observation={:?}/{}",
        observations.status, observations.reason
    );
    assert_eq!(observations.status, ObsStatus::Partial);
    scene.scene.assert_claims(&[]);

    // The fail-once native fault is over: the next calls begin another
    // history. The refused one stays refused.
    for sequence in [7, 8] {
        scene.scene.push(pid, 0, "C_SignInit", sequence);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("same-incarnation-successor", None);
    let coordinator = &scene.scene.real.scene.coordinator;
    let registry = coordinator.registry();
    let targets = registry.joint_feed_targets().collect::<Vec<_>>();
    assert_eq!(targets.len(), 1, "the program gets its keys back");
    let successor = targets[0].bootstrap().proof();
    assert!(successor.reseed_supersedes(&proof));
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof)
    );
    let records = registry.instance_semantic_edges().collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].api_returns, Some(8));
}

fn add_initial_machine_image(scene: &mut MachineScene, pid: u32, image: ImageIdentity) {
    let caller = scene.scene.real.scene.admit(pid, 50);
    let (module, path) = &scene.scene.real.modules[0];
    let admission_endpoints = scene
        .scene
        .real
        .h0
        .0
        .borrow()
        .io
        .endpoints
        .iter()
        .filter(|(_, _, endpoint)| endpoint.file_slot == 0)
        .count();
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_mapping(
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
                admission_endpoints: Some(admission_endpoints),
                admission_reasons: Vec::new(),
            },
            60,
        );
    scene
        .scene
        .real
        .scene
        .coordinator
        .commit_batch(false)
        .unwrap();
    let candidate = scene
        .scene
        .real
        .scene
        .coordinator
        .prepare_legacy_semantic_candidate(caller, scene.scene.real.lane.domain())
        .unwrap();
    scene
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .io
        .targets
        .insert(pid, (candidate.pin(), image));
}

#[test]
fn joint_machine_mixed_image_and_exact_refusal_keeps_pending_continuation() {
    mixed_image_and_exact_refusal_pending(MixedRefusalControl::Pending);
}

#[test]
fn joint_machine_pending_refusal_requires_exact_original_provenance() {
    mixed_image_and_exact_refusal_pending(MixedRefusalControl::Provenance);
}

#[test]
fn joint_machine_resource_flag_with_pending_h3_keeps_originals_local() {
    mixed_image_and_exact_refusal_pending(MixedRefusalControl::ResourcePending);
}

/// Round 13 ruling 3 (N11): C's proof-destroying fallback close
/// replays its heads after a reducer resource failure, so both heads
/// dispose instead of replaying. The fallback-fence gap still names
/// every head the close degraded (`calls=2`), never only the
/// replayed ones.
#[test]
fn joint_machine_fallback_close_counts_heads_disposed_by_resource_failure() {
    mixed_image_and_exact_refusal_pending(MixedRefusalControl::ReplayResource);
}

#[test]
fn joint_machine_negative_only_image_taint_preserves_unrelated_joint() {
    mixed_image_and_exact_refusal_pending(MixedRefusalControl::ImageOnly);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MixedRefusalControl {
    Pending,
    Provenance,
    ResourcePending,
    ImageOnly,
    ReplayResource,
}

/// Calls C's proof-destroying close replayed or disposed (its two
/// retained calls), named in the fallback-fence gap's `calls=`.
const FALLBACK_CLOSE_UNITS: u64 = 2;
