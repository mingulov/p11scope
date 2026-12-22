
/// Absorb-twin for failure batches: an absorbable fault absorbs
/// (typed, counted) instead of failing, so no failure batch exists
/// and delivery is trivially ready: nothing stuck, nothing
/// progressed, no parked cursors, no stuck causes.
#[test]
fn joint_failure_absorbed_move_delivers_trivially_ready() {
    use crate::semantics_objects::journal::joint_audit::DeliverDiagnosis;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    fixture.push_two("C_SignInit", 3);
    fixture.push_two("C_SignInit", 4);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(6, 6, &fault);
    let h0 = fixture.scene.real.h0.clone();
    let voids_before = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    // The collection moves after the audit: post-collection and clean,
    // so the seal absorbs it instead of failing.
    fault.epoch.set(1);
    assert_eq!(
        frame.seal_next(&mut ports, &mut births, &fault),
        Ok(QuantumSealProgress::DeliveryReady),
        "the absorbed seal proceeds"
    );
    let mut diagnosis = DeliverDiagnosis::default();
    let mut remaining = 0;
    assert_eq!(
        frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
        Ok(QuantumSealProgress::DeliveryReady),
        "nothing to deliver is trivially ready"
    );
    assert_eq!(diagnosis.f_stuck, 0, "nothing stuck");
    assert_eq!(diagnosis.f_progress, 0, "nothing progressed");
    assert_eq!(
        frame.park_cursors_for_test(),
        (0, 0),
        "no parks without a failure"
    );
    let stuck_causes = frame.consumer_stuck_causes_for_test();
    assert_eq!(stuck_causes.len(), 2, "both consumers stay bound");
    assert!(
        stuck_causes
            .iter()
            .all(|(_, streak, cause)| *streak == 0 && cause.is_none()),
        "no stuck streaks without a failure: {stuck_causes:?}"
    );
    // Delivery reads no fault cell, so the absorb count below is the
    // seal's alone: exactly one reread absorb, no void.
    let voids_after = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(
        voids_after.audit_fault_absorbed_reread,
        voids_before.audit_fault_absorbed_reread + 1,
        "the post-collection move absorbs as a reread"
    );
    assert_eq!(
        voids_after.void_audit, voids_before.void_audit,
        "absorbing voids nothing"
    );
}

/// Seal-stage diagnostics through the production seal: a stopped
/// adapter refuses the frame seal and counts exactly the `Stopped`
/// gate. The Scene twin pins the shared note; this twin pins the
/// production wrapper's call to the shared guard — bypassing the
/// guard in `seal_in_audit` turns only this test red.
#[test]
fn joint_seal_stopped_adapter_counts_through_frame_seal() {
    use crate::semantics_objects::journal::SealWait;

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let before = ports.read().1.adapter().seal_stage_diagnosis().stopped;
    // Stop the adapter through the production stop: the staged
    // history is healthy, only this seal refuses.
    {
        let (_, owner, _, _, _) = ports.split();
        let (adapter, model) = owner.parts();
        adapter.stop(model);
    }
    let mut remaining = 10;
    assert_eq!(
        frame.seal_next_bounded(&mut ports, &mut births, &fault, &mut remaining),
        Ok(QuantumSealProgress::DeliveryReady),
        "the stopped seal holds its refusal for delivery"
    );
    assert_eq!(
        ports.read().1.adapter().last_seal_wait(),
        SealWait::None,
        "a wrapper refusal waits on nothing"
    );
    assert_eq!(
        ports.read().1.adapter().seal_stage_diagnosis().stopped,
        before + 1,
        "the production seal counts its stopped gate"
    );
    assert!(
        frame.active_seal_for_test().is_none(),
        "a refusal sets no positive delivery"
    );
}

/// Observer-first twin of the idle fresh birth: the caller is born
/// from its exec marker (not a late attach) but is seen only through
/// a non-key record and then stays idle. Its fresh seal has no staged
/// history of its own, so it must wait as future input exactly like
/// the late-attach case: the frame publishes and the lane-wide bound
/// never trips.
#[test]
fn joint_machine_observer_first_exec_birth_idle_waits_as_future_input() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_objects::journal::BirthKind;
    let mut fixture = MachineScene::with_initial_files(1, &[0], true);
    // predating_births stays false: the exec stamp equals the sealed
    // generation, so a marked birth is ExecMarker.
    {
        let mut held = fixture.scene.real.h0.0.borrow_mut();
        held.io
            .enqueue(std::process::id(), 0, "C_CreateObject", 0, 0);
        let mut record = held.io.script.records.pop_back().unwrap();
        record.base.event.pid_tgid |= record.base.event.pid_tgid >> 32;
        record.base.event.duration_ns = 1;
        record.base.event.target_function = p11scope_ebpf_common::FUNCTION_NONE;
        assert_ne!(record.base.event.pid_tgid as u32, 0);
        assert_eq!(
            record.base.event.target_function,
            p11scope_ebpf_common::FUNCTION_NONE
        );
        let bytes = crate::events::record_bytes(&record.base);
        drop(held);
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!("the idle caller must never refuse the lane: {reason:?}"),
        }
    }
    assert!(
        fixture
            .native
            .birth_outcomes
            .iter()
            .any(|(file, result)| *file == 0 && *result == Ok(BirthKind::ExecMarker)),
        "precondition: the caller is born from its exec marker: {:?}",
        fixture.native.birth_outcomes
    );
    assert!(
        published,
        "the observer-first idle birth waits as future input; the frame still publishes: {:?}",
        fixture.machine.diagnostic_snapshot_for_test()
    );
    fixture.machine.set_finish_no_progress_since_for_test(Some(
        std::time::Instant::now() - std::time::Duration::from_secs(7),
    ));
    for n in 0..64 {
        if let Err(reason) = fixture.service(1) {
            panic!("idle poll {n} past the bound must not stop the lane: {reason:?}");
        }
    }
    assert!(audit_no_progress_gaps(&fixture).is_empty(), "no stop gap");
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// A wholly Joint-held duplicate birth must never re-offer, even when
/// per-key witness storage is short: the validated AlreadySelected
/// decision resolves before any per-key witness allocation. Covers
/// ample room, batch-wide failure, partial room reaching the per-key
/// arm, and the fresh-key failure control. Requires zero re-offers
/// and zero observation losses for the wholly Joint-held duplicate;
/// the fresh control proves each pressure arm fires and re-offers.
#[test]
fn joint_birth_per_key_resource_skips_healthy_joint_duplicate() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::BirthKind;

    const AMPLE: usize = 1_048_576;
    const PER_KEY_ROOMS: [usize; 4] = [512, 768, 1024, 1536];

    struct Trial {
        installed: usize,
        reoffers: usize,
        caller_bound: Vec<bool>,
        consumes: usize,
        refusals: Vec<String>,
        deferred: Vec<String>,
        accepted: Vec<bool>,
        losses: usize,
        loss_ids: usize,
        joint_feeds: usize,
    }

    let run = |room: usize, joint: bool| -> Trial {
        let (mut scene, ingested, attached, _) = prepared_birth_originals(1, false, false);
        {
            let coordinator = &mut scene.real.scene.coordinator;
            let (key, caller) = {
                let batch = coordinator.prepared_semantic_batch().unwrap();
                let input = batch.admissions().next().expect("one admission");
                (input.instance_key_for_test(), input.journal_binding().3)
            };
            if joint {
                let proof = {
                    coordinator
                        .prepared_semantic_batch()
                        .unwrap()
                        .claims()
                        .map(|(_, result)| *result)
                        .next()
                        .expect("one claim")
                        .expect("claim ok")
                };
                let receipt = BootstrapReceipt::scripted(
                    proof,
                    BirthKind::ExecMarker,
                    0,
                    attached.generation(),
                );
                assert!(
                    coordinator
                        .registry_mut()
                        .install_joint_receipt(key.clone(), receipt),
                    "the grant installs"
                );
                coordinator
                    .registry_mut()
                    .note_instance(AdmittedInstance::scripted(key.clone(), caller));
                coordinator.registry_mut().publish();
                assert_eq!(
                    coordinator.registry().joint_feeds(),
                    1,
                    "the duplicate's feed is installed Joint"
                );
                let start = coordinator.registry().begin_joint_registrations();
                coordinator
                    .registry_mut()
                    .note_instance(AdmittedInstance::scripted(key, caller));
                coordinator.restage_prepared_registrations_for_test(start);
            }
        }
        let minted_before = scene.real.h0.0.borrow().capture.router.instances_minted();
        assert!(
            minted_before >= 1,
            "room {room} joint {joint}: the collecting capture holds an observation to evict"
        );
        let prior = scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .router
            .take_observation_losses();
        assert!(
            prior.is_empty(),
            "room {room} joint {joint}: no losses before the birth decision"
        );
        let (installed, reoffer_keys, caller_bound, consumes, refusals, deferred, joint_feeds) = {
            let coordinator = &mut scene.real.scene.coordinator;
            coordinator
                .registry()
                .clamp_semantic_resource_room_for_test(room);
            let mut births = RetainedJointBirths::new();
            let mut consumes = 0;
            let disposition = coordinator
                .decide_joint_births(
                    &ingested,
                    &scene.producers,
                    &mut births,
                    |_, _, _, _, _, _| {
                        consumes += 1;
                        Err(crate::attach::BirthObservationRefusal::RowUnreadable)
                    },
                )
                .unwrap();
            let refusals = staged_birth_refusals(coordinator);
            let deferred: Vec<String> = coordinator
                .registry()
                .staged_scope_gaps_for_test()
                .into_iter()
                .filter(|(subject, _)| {
                    subject == "Joint birth deferred; retained S1 until re-offer"
                })
                .map(|(_, reason)| reason)
                .collect();
            let joint_feeds = coordinator.registry().joint_feeds();
            let installed = disposition.installed;
            let caller_bound: Vec<bool> = disposition
                .reoffers
                .iter()
                .map(|r| r.caller.is_some())
                .collect();
            let reoffer_keys: Vec<(p11scope_ebpf_common::ImageIdentity, u32)> = disposition
                .reoffers
                .iter()
                .map(|r| (r.image, r.file))
                .collect();
            let reoffers = reoffer_keys.len();
            assert_eq!(
                reoffers,
                disposition.reoffers.len(),
                "room {room} joint {joint}: re-offer census"
            );
            (
                installed,
                reoffer_keys,
                caller_bound,
                consumes,
                refusals,
                deferred,
                joint_feeds,
            )
        };
        let mut accepted = Vec::new();
        for (image, file) in &reoffer_keys {
            let ok = scene
                .real
                .h0
                .0
                .borrow_mut()
                .capture
                .reoffer_birth_for(*image, *file);
            accepted.push(ok);
        }
        let losses = scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .router
            .take_observation_losses();
        let loss_ids: usize = losses.iter().map(|loss| loss.ids.len()).sum();
        Trial {
            installed,
            reoffers: reoffer_keys.len(),
            caller_bound,
            consumes,
            refusals,
            deferred,
            accepted,
            losses: losses.len(),
            loss_ids,
            joint_feeds,
        }
    };

    // Ample room: the healthy duplicate stays final AlreadySelected
    // with no re-offer, no consume and no loss; the fresh control
    // reaches the native callback.
    let ample_joint = run(AMPLE, true);
    assert_eq!(ample_joint.installed, 0, "ample joint: installs nothing");
    assert_eq!(ample_joint.reoffers, 0, "ample joint: never re-offers");
    assert_eq!(ample_joint.consumes, 0, "ample joint: never consumes");
    assert_eq!(
        ample_joint.refusals,
        ["joint_birth_registration_AlreadySelected"],
        "ample joint: final duplicate verdict"
    );
    assert!(
        ample_joint.deferred.is_empty(),
        "ample joint: no delay for a final duplicate"
    );
    assert_eq!(ample_joint.losses, 0, "ample joint: no observation loss");
    assert_eq!(ample_joint.loss_ids, 0, "ample joint: no lost ids");
    assert_eq!(ample_joint.joint_feeds, 1, "ample joint: healthy feed kept");
    let ample_fresh = run(AMPLE, false);
    assert_eq!(ample_fresh.consumes, 1, "ample fresh: reaches native");
    assert_eq!(
        ample_fresh.installed, 0,
        "ample fresh: native refusal installs nothing"
    );
    assert_eq!(
        ample_fresh.reoffers, 0,
        "ample fresh: native refusal is final"
    );
    assert_eq!(
        ample_fresh.refusals,
        ["joint_birth_native_RowUnreadable"],
        "ample fresh: native verdict"
    );
    assert!(
        ample_fresh.deferred.is_empty(),
        "ample fresh: no delay past the capacity arms"
    );

    // Batch-wide failure: the healthy duplicate is skipped with no
    // delay; the fresh control defers caller-less.
    let empty_joint = run(0, true);
    assert_eq!(empty_joint.installed, 0, "batch joint: installs nothing");
    assert_eq!(empty_joint.reoffers, 0, "batch joint: never re-offers");
    assert_eq!(empty_joint.consumes, 0, "batch joint: never consumes");
    assert!(
        empty_joint.refusals.is_empty(),
        "batch joint: no permanent refusal for a skipped duplicate"
    );
    assert!(
        empty_joint.deferred.is_empty(),
        "batch joint: no delay when nothing was delayed"
    );
    assert_eq!(empty_joint.losses, 0, "batch joint: no observation loss");
    assert_eq!(empty_joint.joint_feeds, 1, "batch joint: healthy feed kept");
    let empty_fresh = run(0, false);
    assert_eq!(empty_fresh.installed, 0, "batch fresh: installs nothing");
    assert_eq!(empty_fresh.reoffers, 1, "batch fresh: defers its birth");
    assert_eq!(
        empty_fresh.caller_bound,
        [false],
        "batch fresh: batch-wide re-offers name no caller"
    );
    assert_eq!(empty_fresh.consumes, 0, "batch fresh: refuses before New");
    assert!(
        empty_fresh.refusals.is_empty(),
        "batch fresh: no permanent refusal for a deferred birth"
    );
    assert_eq!(
        empty_fresh.deferred,
        ["joint_birth_deferred_resource_capacity: 1 calls of 1 processes"],
        "batch fresh: counted delay gap"
    );
    assert_eq!(
        empty_fresh.accepted,
        [true],
        "batch fresh: re-offer applies"
    );
    assert_eq!(
        empty_fresh.losses, 1,
        "batch fresh: eviction loss disclosed"
    );
    assert_eq!(empty_fresh.loss_ids, 1, "batch fresh: one lost id");

    // Partial room reaching the per-key arm: the healthy duplicate
    // still stays final with zero re-offers and zero losses; the
    // fresh control re-offers caller-bound through the same arm.
    for room in PER_KEY_ROOMS {
        let joint_trial = run(room, true);
        assert_eq!(
            joint_trial.installed, 0,
            "room {room} joint: installs nothing"
        );
        assert_eq!(
            joint_trial.reoffers, 0,
            "room {room} joint: per-key capacity never re-offers a healthy duplicate"
        );
        assert_eq!(joint_trial.consumes, 0, "room {room} joint: never consumes");
        assert_eq!(
            joint_trial.refusals,
            ["joint_birth_registration_AlreadySelected"],
            "room {room} joint: final duplicate verdict"
        );
        assert!(
            joint_trial.deferred.is_empty(),
            "room {room} joint: no delay for a final duplicate"
        );
        assert_eq!(
            joint_trial.losses, 0,
            "room {room} joint: no observation loss"
        );
        assert_eq!(joint_trial.loss_ids, 0, "room {room} joint: no lost ids");
        assert_eq!(
            joint_trial.joint_feeds, 1,
            "room {room} joint: healthy feed kept"
        );
        let fresh_trial = run(room, false);
        assert_eq!(
            fresh_trial.installed, 0,
            "room {room} fresh: installs nothing"
        );
        assert_eq!(
            fresh_trial.reoffers, 1,
            "room {room} fresh: per-key pressure re-offers"
        );
        assert_eq!(
            fresh_trial.caller_bound,
            [true],
            "room {room} fresh: per-key re-offers are caller-bound"
        );
        assert_eq!(
            fresh_trial.consumes, 0,
            "room {room} fresh: refuses before New"
        );
        assert!(
            fresh_trial.refusals.is_empty(),
            "room {room} fresh: no permanent refusal for a deferred birth"
        );
        assert_eq!(
            fresh_trial.deferred,
            ["joint_birth_deferred_resource_capacity"],
            "room {room} fresh: counted delay gap"
        );
        assert_eq!(
            fresh_trial.accepted,
            [true],
            "room {room} fresh: re-offer applies"
        );
        assert_eq!(
            fresh_trial.losses, 1,
            "room {room} fresh: eviction loss disclosed"
        );
        assert_eq!(fresh_trial.loss_ids, 1, "room {room} fresh: one lost id");
    }
}

/// SHED-COUNT twin: one call buried behind a full H0 quantum of ambient
/// FORK records is in no counter after a single transaction (the loaded
/// cell's `entered 25 vs shed 24` shape, without load and without root);
/// draining to quiescence settles the equation. Deterministic: 1,025
/// forks fill the first 1,024-record quantum, so the straddling call at
/// position 1,026 sheds only in the second transaction.
#[test]
fn joint_machine_flood_buried_call_balances_only_at_drain_quiescence() {
    use p11scope_ebpf_common::{Event, event_type};
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    for index in 0..1025u32 {
        let child = 2000 + index;
        let fork = Event {
            event_type: event_type::FORK,
            pid_tgid: (u64::from(child) << 32) | u64::from(child),
            session: u64::from(child),
            ts_ns: 2_000_000 + u64::from(index),
            ..Event::default()
        };
        fixture
            .scene
            .drain
            .source_mut()
            .push_record(crate::events::event_bytes(&fork));
    }
    // One straddling CALL: a valid entry whose epoch moved at return (the
    // live held-sign shape). It sheds at route time without any scan or
    // binding, so the twin pins the backlog alone.
    {
        let pid = std::process::id();
        let mut held = fixture.scene.real.h0.0.borrow_mut();
        held.io.enqueue(pid, 0, "C_SignInit", 0, 0);
        held.io.advance_queued_tail_return_epoch();
        let mut record = held.io.script.records.pop_back().unwrap();
        record.base.event.pid_tgid |= record.base.event.pid_tgid >> 32;
        record.base.event.duration_ns = 1;
        record.base.event.target_function = p11scope_ebpf_common::FUNCTION_NONE;
        let bytes = crate::events::record_bytes(&record.base);
        drop(held);
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    let shed_before = fixture.scene.real.lane.shed_calls_disclosed();
    let api_before: u64 = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.api_returns)
        .sum();
    let txns = crate::events::drive_until_idle(6, || {
        let mut published = false;
        for _ in 0..64 {
            let progress = fixture
                .service(1024)
                .expect("scripted services never refuse");
            if progress == crate::inventory_semantics::JointServiceProgress::Published {
                published = true;
                break;
            }
        }
        assert!(
            published,
            "one scripted transaction publishes within 64 services"
        );
        Ok::<bool, std::convert::Infallible>(!crate::events::events_head_pending(
            &fixture.scene.drain,
        ))
    })
    .unwrap()
    .expect("the flood drains within the bound");
    let shed_after = fixture.scene.real.lane.shed_calls_disclosed();
    let api_after: u64 = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.api_returns)
        .sum();
    let counted = shed_after.saturating_sub(shed_before);
    assert_eq!(
        1, counted,
        "every entered call is counted: entered 1 vs shed {counted}"
    );
    assert_eq!(
        api_after, api_before,
        "the flood and the shed call attribute nothing"
    );
    assert_eq!(txns, 2, "one quantum for the forks, one for the call");
}

/// Drive one more birth quantum on a prepared scene: push calls, collect,
/// tick, admit, prepare, ingest and claim. Mirrors
/// `prepared_birth_with_flags` per-quantum flow on an existing scene. The
/// attachment and closure grant come from the first quantum (the scene
/// mints and seals its attachment once); ingestion between collects
/// advances the adapter past the consumed cut.
fn drive_birth_quantum(
    scene: &mut JointScene,
    pid: u32,
    caller: crate::discovery::caller_registry::CallerId,
    files: &[u32],
    seq_base: u64,
) -> (
    IngestedRaw,
    crate::semantics_objects::journal::JournalDomainProof,
) {
    for file in files {
        scene.push(pid, *file, "C_CreateObject", seq_base + u64::from(*file));
    }
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, files);
    scene.prepare_batch(batch, files.len());
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let (ingested, _, _) = scene.ingest_with_grant(raw);
    let mut count = 0;
    let mut first_proof = None;
    while let Some((_, proof)) = scene
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&scene.producers, &ingested)
        .unwrap()
    {
        if first_proof.is_none() {
            first_proof = Some(proof.expect("the claim attests"));
        }
        count += 1;
    }
    assert_eq!(count, files.len(), "every admission claims");
    (ingested, first_proof.expect("at least one claim"))
}

/// Decide births with the real native consume path (validate plus
/// finish_birth over stamped native rows), then stage and finish.
/// Returns installs and pending re-offers (returned, never executed
/// without a machine).
fn decide_and_finish_births(
    scene: &mut JointScene,
    ingested: &IngestedRaw,
    attached: &crate::attach::AttachedSemanticSet,
    births: &mut crate::inventory_semantics::RetainedJointBirths,
) -> (usize, usize) {
    let h0 = scene.real.h0.clone();
    let publisher = NativePublisher::build();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            ingested,
            &scene.producers,
            births,
            |candidate, absence, input, binding, proof, adapter| {
                let (row, control, _) =
                    publisher.publish_stamped(&["0", "0"], attached.generation());
                let mut rows = NativeBirthRows { row, control };
                let mut owned = h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.validate_birth_candidate(io, &candidate, false)?;
                let witness = capture.finish_birth(
                    candidate, absence, input, binding, attached, proof, adapter, &mut rows,
                )?;
                Ok(witness)
            },
        )
        .unwrap();
    while scene
        .real
        .scene
        .coordinator
        .stage_next_prepared_admission(false, true)
    {}
    assert!(
        scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&scene.real.lane)
    );
    (disposition.installed, disposition.reoffers.len())
}

/// Count staged terminal birth-gap recordings: the unavailable
/// subject only, excluding the post-install reseed refusal (a birth
/// that installed then failed to reseed at the drain is installed,
/// not dropped). Deferred gaps are transient delay notices, not
/// terminal outcomes: each deferred offer is counted through its
/// pending re-offer instead.
fn staged_final_birth_gaps(scene: &JointScene) -> u64 {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .iter()
        .filter(|gap| {
            gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT
                && gap.reason != "joint_birth_segment_unresumable"
        })
        .count() as u64
}

/// Birth-funnel conservation on the production seam: every sighting
/// receipt that carries a birth either installs or is counted exactly
/// once — at a silent gate (the funnel), at the association (a
/// terminal birth gap), or as a pending re-offer. Deferred gaps are
/// transient delay notices, not terminal outcomes: each deferred
/// offer is counted through its pending re-offer instead. Offers
/// formed minus births installed must equal silent drops plus
/// terminal gaps plus pending re-offers; anything else is silent loss.
#[test]
fn joint_birth_funnel_accounts_every_offer() {
    use crate::inventory_semantics::RetainedJointBirths;

    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    // Q1: two providers birth and install through the real consume path.
    let (mut scene, ingested, attached, _grant) = prepared_birth_originals(2, false, false);
    let formed_q1 = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed_q1 > 0, "Q1 sightings formed birth offers");
    let mut births = RetainedJointBirths::new();
    let (installed_q1, pending_q1) =
        decide_and_finish_births(&mut scene, &ingested, &attached, &mut births);
    assert!(
        installed_q1 > 0,
        "Q1 births install, so the equation is non-vacuous"
    );
    let pid = std::process::id();
    let caller = scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .find_by_image(scene.real.lane.domain(), image)
        .expect("Q1 bound the image")
        .caller();
    let files = vec![0u32, 1u32];
    // Q2: re-armed offers for the now-Joint keys (AdmittedFirst arm).
    assert!(
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .rearm_image_for_reseed(image)
            > 0,
        "Q2 re-arms its keys"
    );
    let (ingested, _) = drive_birth_quantum(&mut scene, pid, caller, &files, 3);
    let mut births = RetainedJointBirths::new();
    let (_, pending_q2) = decide_and_finish_births(&mut scene, &ingested, &attached, &mut births);
    // Q3: re-armed retry offers (Continued arm) under clamped storage,
    // so the association defers instead of installing.
    assert!(
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .rearm_image_for_reseed(image)
            > 0,
        "Q3 re-arms its keys"
    );
    let (ingested, _) = drive_birth_quantum(&mut scene, pid, caller, &files, 5);
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let h0 = scene.real.h0.clone();
    let publisher = NativePublisher::build();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |candidate, absence, input, binding, proof, adapter| {
                let (row, control, _) =
                    publisher.publish_stamped(&["0", "0"], attached.generation());
                let mut rows = NativeBirthRows { row, control };
                let mut owned = h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.validate_birth_candidate(io, &candidate, false)?;
                let witness = capture.finish_birth(
                    candidate, absence, input, binding, &attached, proof, adapter, &mut rows,
                )?;
                Ok(witness)
            },
        )
        .unwrap();
    assert_eq!(
        disposition.installed, 0,
        "clamped storage defers every Q3 birth before any install"
    );
    let pending_q3 = disposition.reoffers.len();
    assert!(
        pending_q3 > 0,
        "Q3 deferrals re-offer, so the equation is non-vacuous"
    );
    // The equation, over the whole run.
    let (formed, _) = scene.real.h0.0.borrow().capture.birth_offer_counts();
    let installed = scene.real.scene.coordinator.joint_births_installed();
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    let finals = staged_final_birth_gaps(&scene);
    let pending = (pending_q1 + pending_q2 + pending_q3) as u64;
    assert!(
        formed >= installed,
        "installs never exceed formed offers: {formed} formed vs {installed} installed"
    );
    assert_eq!(
        funnel.total_silent_drops(),
        0,
        "the hot path drops nothing silently"
    );
    assert_eq!(
        formed - installed,
        funnel.total_silent_drops() + finals + pending,
        "every formed offer installed or counted: {formed} formed, {installed} installed"
    );
}
