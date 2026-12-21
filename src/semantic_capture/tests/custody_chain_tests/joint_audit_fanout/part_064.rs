
/// Staged-grant twin: a deferred re-offer for a touched never-Joint
/// row with a staged unapplied grant for its key still declines
/// without evicting. The grant is a birth mid-flight there;
/// evicting would orphan it.
#[test]
fn joint_reoffer_declines_staged_grant_stranded_key() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let proof = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("one prepared batch")
        .claims()
        .next()
        .expect("one prepared claim")
        .1
        .expect("the claim proves");
    let receipt = crate::semantics_objects::journal::BootstrapReceipt::scripted(
        proof,
        crate::semantics_objects::journal::BirthKind::AttachObserved,
        0,
        0,
    );
    let key = input.instance_key_for_test();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Stage a grant for the touched key without applying it: a
    // birth mid-flight the eviction must not orphan.
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .install_joint_receipt(key.clone(), receipt),
        "the staged grant fits"
    );
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a key with a staged grant is never evicted"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Exhausted twin: a stranded re-offer whose eviction fails (the
/// image retired under it) reports exhausted, not declined: the
/// original refusal lands final exactly once under the retained-S1
/// subject with the exhausted count.
#[test]
fn joint_reoffer_stranded_eviction_failure_reports_exhausted() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .instance_key_for_test();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    // Retire the image under the re-offer: the stranded eviction
    // finds no live observation to re-mint on.
    let image = disposition.reoffers[0].image;
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    let _ = capture.capture.router.retire_image(image);
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a stranded re-offer with no live observation reports exhausted"
    );
    drop(capture);
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 0, 1),
        "the failed eviction counts as exhausted"
    );
    let finals: Vec<String> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        finals
            .iter()
            .filter(|reason| !reason.starts_with("joint_birth_capacity_held")
                && !reason.starts_with("joint_birth_reoffer_no_evict"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["semantic_resource_capacity"],
        "the original refusal lands final exactly once: {finals:?}"
    );
    assert!(
        finals
            .iter()
            .any(|reason| reason == "joint_birth_reoffer_no_evict unprotected_no_reoffer_birth"),
        "the failed eviction names its missing birth state: {finals:?}"
    );
}

/// Full-registry twin: a touched never-Joint row that fills the
/// last registry slot still declines without evicting. The fresh
/// instance could not register (InstanceCapacity), so evicting
/// would destroy live S1 attribution for no replacement row.
#[test]
fn joint_reoffer_declines_full_registry_stranded_key() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .instance_key_for_test();
    scene.real.scene.coordinator.registry_mut().publish();
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // One applied row, one slot: no room for the fresh instance.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reference_instance_limit(1);
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a stranded row with no free slot is never evicted"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Mixed-partition twin (receipt quantifier): one observation with
/// two partitions — the first partition's row is receipted (a
/// void-ended Joint feed, touched) while the second is stranded
/// (touched, never Joint). The deferred re-offer for the
/// observation still declines with both partitions intact: ANY
/// receipted matching row protects the WHOLE observation.
/// Requiring every row to be receipted would evict here.
#[test]
fn joint_reoffer_declines_mixed_partition_receipted_observation() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::BirthKind;
    use crate::semantics_objects::journal::tests::{ENTRY_NS, end_bytes};
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Double-mapped file 0: one observation, two partitions (same
    // setup as the mixed-partition batch-deferral twin).
    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    scene.real.h0.0.borrow_mut().io.double_mapped.insert(0);
    let pid = std::process::id();
    let caller = scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    scene.push(pid, 0, "C_CreateObject", 1);
    let (mut begin, _) = scene.encoded(pid, 0, "C_CreateObject", 2);
    let second_ip = {
        let held = scene.real.h0.0.borrow();
        let (base, _, _) = held.io.scan_input(0);
        let slot = held.io.slot(0, "C_CreateObject");
        let endpoint = held.io.endpoint(slot).expect("create slot resolves");
        base + DOUBLE_MAP_STRIDE + endpoint.offset
    };
    begin[56..64].copy_from_slice(&second_ip.to_le_bytes());
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 10);
    scene.drain.source_mut().push_record(begin.to_vec());
    scene.drain.source_mut().push_record(end.to_vec());
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &[0]);
    scene.prepare_batch(batch, 2);
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let (ingested, _, _) = scene.ingest_with_grant(raw);
    let mut count = 0;
    while let Some((_, claim)) = scene
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&scene.producers, &ingested)
        .unwrap()
    {
        count += 1;
        assert!(claim.is_ok(), "both originals claim");
    }
    assert_eq!(count, 2);
    let attached = attachment(&mut scene);
    assert!(
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let inputs: Vec<_> = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .cloned()
        .collect();
    assert_eq!(inputs.len(), 2, "both calls admitted");
    let routers: Vec<_> = inputs
        .iter()
        .map(|input| input.journal_binding().2)
        .collect();
    assert_ne!(routers[0], routers[1], "the calls join distinct partitions");
    let key0 = inputs[0].instance_key_for_test();
    let key1 = inputs[1].instance_key_for_test();
    let proof = {
        let proofs: Vec<_> = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .claims()
            .map(|(_, result)| *result)
            .collect();
        assert_eq!(proofs.len(), 2, "both admissions claimed");
        proofs[0].expect("first claim ok")
    };
    let receipt =
        BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, attached.generation());
    assert!(
        coordinator
            .registry_mut()
            .install_joint_receipt(key0.clone(), receipt),
        "the first partition's grant installs"
    );
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key0.clone(), caller));
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key1.clone(), caller));
    coordinator.registry_mut().publish();
    assert_eq!(
        coordinator.registry().joint_feeds(),
        1,
        "only the first partition's feed is installed Joint"
    );
    // Void-end the Joint feed (keeps the receipt) and touch BOTH
    // rows: key0 is receipted+touched, key1 is stranded.
    coordinator
        .registry_mut()
        .pose_void_ended_feed_for_test(&key0, 1);
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key0, 1);
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key1, 1);
    // Non-vacuity: exactly one feed holds a receipt.
    let receipted = coordinator
        .registry()
        .instance_semantic_edges()
        .filter(|edge| edge.feed.selected_receipt().is_some())
        .count();
    assert_eq!(receipted, 1, "exactly the voided feed holds a receipt");
    coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("batch-wide deferral decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the mixed receipt re-offers its observation once"
    );
    let image = disposition.reoffers[0].image;
    let file = disposition.reoffers[0].file;
    let domain = scene.real.lane.domain();
    let before = scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, file);
    assert_eq!(
        before.len(),
        2,
        "both partitions are observed before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "one receipted row protects the whole mixed observation"
    );
    drop(capture);
    let after = scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, file);
    assert_eq!(after, before, "no partition evicts and nothing re-mints");
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// Two-observation twin (eviction scoping): file 0's row is
/// receipted (a void-ended Joint feed, touched) while file 1's row
/// is stranded. Both deferred re-offers execute: file 0 declines
/// with its observation intact while file 1 evicts and re-mints —
/// only the eligible observation is evicted. A receipted row must
/// not protect a disjoint observation (dropping the router filter
/// would decline both).
#[test]
fn joint_reoffer_evicts_only_eligible_of_two_observations() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(2, false, false);
    let inputs: Vec<_> = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .cloned()
        .collect();
    assert_eq!(inputs.len(), 2, "both files admitted");
    let domain = scene.real.lane.domain();
    // Match each admission to its file through the live capture:
    // observations are per file, routers are per partition.
    let file_of = |router| {
        [0, 1]
            .into_iter()
            .find(|file| {
                scene
                    .real
                    .h0
                    .0
                    .borrow()
                    .capture
                    .router()
                    .current_instances(domain, inputs[0].journal_binding().1, *file)
                    .contains(&router)
            })
            .expect("the admitted router is observed on its file")
    };
    let files: Vec<u32> = inputs
        .iter()
        .map(|input| file_of(input.journal_binding().2))
        .collect();
    assert_ne!(files[0], files[1], "the admissions sit on distinct files");
    let key0 = inputs
        .iter()
        .find(|input| file_of(input.journal_binding().2) == 0)
        .expect("file 0 admitted")
        .instance_key_for_test();
    let key1 = inputs
        .iter()
        .find(|input| file_of(input.journal_binding().2) == 1)
        .expect("file 1 admitted")
        .instance_key_for_test();
    let (_, _, _, caller) = inputs[0].journal_binding();
    let proof = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .claims()
        .next()
        .expect("a prepared claim")
        .1
        .expect("the claim proves");
    let receipt = crate::semantics_objects::journal::BootstrapReceipt::scripted(
        proof,
        crate::semantics_objects::journal::BirthKind::AttachObserved,
        0,
        0,
    );
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(
        coordinator
            .registry_mut()
            .install_joint_receipt(key0.clone(), receipt),
        "file 0's birth installs for the new key"
    );
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key0.clone(), caller));
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key1.clone(), caller));
    coordinator.registry_mut().publish();
    // File 0: void-ended Joint feed (keeps the receipt), touched.
    // File 1: stranded (touched, never Joint).
    coordinator
        .registry_mut()
        .pose_void_ended_feed_for_test(&key0, 1);
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key0, 1);
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key1, 1);
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        2,
        "each file's birth re-offers its own observation"
    );
    let mut files: Vec<u32> = disposition.reoffers.iter().map(|r| r.file).collect();
    files.sort_unstable();
    assert_eq!(files, [0, 1], "one re-offer per file");
    let image = disposition.reoffers[0].image;
    let before0 = scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    let before1 = scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 1);
    assert!(
        !before0.is_empty() && !before1.is_empty(),
        "both observations are live before the re-offers"
    );
    // File 0's re-offer declines; file 1's evicts.
    for file in [0, 1] {
        let reoffer = disposition
            .reoffers
            .iter()
            .find(|r| r.file == file)
            .expect("one re-offer per file");
        let coordinator = &mut scene.real.scene.coordinator;
        let mut capture = scene.real.h0.0.borrow_mut();
        let evicted = coordinator.execute_birth_reoffer(&mut capture.capture, reoffer);
        drop(capture);
        assert_eq!(
            evicted,
            file == 1,
            "only file 1's stranded observation evicts"
        );
    }
    let after0 = scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    let after1 = scene
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 1);
    assert_eq!(
        after0, before0,
        "file 0's observation stays exactly as it was"
    );
    assert!(
        after1.is_empty(),
        "file 1's observation evicted for re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (1, 1, 0),
        "one armed eviction beside one decline"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "only the declined re-offer lands a final gap"
    );
}
