
/// Two-row twin (atomic eviction): one double-mapped observation
/// holds TWO stranded rows (touched, never Joint, no receipts)
/// with exactly one free registry slot. The deferred re-offer
/// declines with both partitions intact: the eviction is atomic
/// over the whole observation but viability proves only one
/// replacement, so evicting would strand the second row. Both
/// rows stay live with their counts beside funnel (0,1,0).
#[test]
fn joint_reoffer_declines_two_stranded_rows_one_free_slot() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::tests::{ENTRY_NS, end_bytes};
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Double-mapped file 0: one observation, two partitions (same
    // setup as the mixed-partition twins).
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
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key0.clone(), caller));
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key1.clone(), caller));
    coordinator.registry_mut().publish();
    // Both rows touched, neither receipted: two stranded rows on one
    // observation.
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key0, 1);
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key1, 1);
    // Exactly one free slot for the two rows.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reference_instance_limit(3);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .count(),
        2,
        "exactly the two rows are registered"
    );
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
            |_, _, _, _, _, _| panic!("batch-wide deferral decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the observation re-offers once"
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
        "a two-row observation never evicts: one free slot cannot replace two rows"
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
    assert_eq!(after, before, "both partitions stay exactly as observed");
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
    // Both rows stay live with their counts: the kept observation
    // keeps routing their calls.
    let edges: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(edges.len(), 2, "both rows retained");
    for edge in &edges {
        assert_eq!(
            edge.api_returns,
            Some(1),
            "each kept row holds its staged count"
        );
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .registry()
                .instance_lifecycle_for_test(edge.id),
            Some(crate::discovery::caller_registry::instance_input::InstanceLifecycle::Observed),
            "each kept row stays live"
        );
    }
}

/// Two-row twin (the rule, not capacity): the same double-mapped
/// two-stranded-row observation with plenty of free registry slots
/// still declines. Multi-row observations are never evicted,
/// however many slots are free — no capacity arithmetic.
#[test]
fn joint_reoffer_declines_two_stranded_rows_despite_free_slots() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::tests::{ENTRY_NS, end_bytes};
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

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
    let key0 = inputs[0].instance_key_for_test();
    let key1 = inputs[1].instance_key_for_test();
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key0.clone(), caller));
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key1.clone(), caller));
    coordinator.registry_mut().publish();
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key0, 1);
    coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key1, 1);
    // No limit clamp: the default table holds thousands of free
    // slots, far more than the two rows.
    assert!(
        scene.real.scene.coordinator.registry().instance_limit() - 2 > 1000,
        "plenty of free slots for the two rows"
    );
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
            |_, _, _, _, _, _| panic!("batch-wide deferral decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the observation re-offers once"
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
        "a two-row observation never evicts, however many slots are free"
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
    assert_eq!(after, before, "both partitions stay exactly as observed");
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

/// A same-proof birth for a fallback-closed proof-destroyed feed
/// refuses at the association, before any install or witness: the
/// drain would refuse it as segment-unresumable, so installing
/// would only churn grants and fill the retained table with
/// witnesses no staging can ever consume.
#[test]
fn joint_birth_refuses_doomed_segment_before_install() {
    assert_eq!(
        doomed_segment_birth_refusals(None),
        vec!["joint_birth_install_segment_unresumable".to_string()],
        "the doomed birth names its install-time refusal exactly once"
    );
}

/// The same doomed birth while the adapter's successor decision holds
/// a fallback backoff on the proof's key: the probe names the backoff
/// (`successor_backoff`) instead of the plain doom, and once the wait
/// is served the same birth names the plain doom again.
#[test]
fn joint_birth_names_successor_backoff_before_install() {
    assert_eq!(
        doomed_segment_birth_refusals(Some(5)),
        vec!["joint_birth_install_successor_backoff".to_string()],
        "a standing backoff names the wait, exactly once"
    );
    assert_eq!(
        doomed_segment_birth_refusals(Some(0)),
        vec!["joint_birth_install_segment_unresumable".to_string()],
        "a served backoff names the plain doom"
    );
}

/// Drive one doomed same-proof birth through `prepare_joint_births`,
/// optionally with a fallback fence of `backoff` passes posed on the
/// doomed proof's key; returns the birth-unavailable gap reasons.
fn doomed_segment_birth_refusals(backoff: Option<u32>) -> Vec<String> {
    let (reasons, _, reoffers) =
        doomed_segment_birth_refusals_with(EarlyBirthGate::Doom(backoff), None);
    assert_eq!(reoffers, 0, "a doomed birth is final, never re-offered");
    reasons
}

/// B3 (round 13): the deterministic early refusals (session health,
/// segment doom with its backoff, the stuck bar) decide before any
/// fallible per-key witness or registration reservation. The room is
/// searched down to the least that still admits the batch's
/// registration plan (one byte less defers the whole batch on plan
/// storage), so the per-key witness reservation has nothing left: the
/// doomed birth must still name its own refusal exactly once, with no
/// per-key resource deferral and no re-offer.
#[test]
fn joint_birth_backoff_refusal_precedes_witness_reservation() {
    const RESOURCE: &str = "joint_birth_deferred_resource_capacity";
    for (gate, reason) in [
        (
            EarlyBirthGate::Doom(Some(5)),
            "joint_birth_install_successor_backoff",
        ),
        (
            EarlyBirthGate::Doom(None),
            "joint_birth_install_segment_unresumable",
        ),
        (
            EarlyBirthGate::Unhealthy,
            "joint_birth_reseed_session_unhealthy",
        ),
        (EarlyBirthGate::Stuck, "joint_birth_reseed_stuck_barred"),
    ] {
        // A batch-wide deferral (association or plan storage) names
        // no caller; a per-key resource deferral names the birth's.
        let plan_deferred = |room: usize| {
            let (unavailable, deferred, _) = doomed_segment_birth_refusals_with(gate, Some(room));
            unavailable.is_empty()
                && !deferred.is_empty()
                && deferred.iter().all(|(caller, _)| caller.is_none())
        };
        let (mut low, mut high) = (0usize, 1usize << 22);
        assert!(plan_deferred(low), "{gate:?}: no room defers the plan");
        assert!(!plan_deferred(high), "{gate:?}: ample room admits the plan");
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if plan_deferred(mid) {
                low = mid;
            } else {
                high = mid;
            }
        }
        let (unavailable, deferred, reoffers) =
            doomed_segment_birth_refusals_with(gate, Some(high));
        assert!(
            deferred.iter().all(|(_, deferred)| deferred != RESOURCE),
            "{gate:?}: no per-key resource deferral at room {high}"
        );
        assert_eq!(
            (unavailable, deferred, reoffers),
            (vec![reason.to_string()], Vec::new(), 0),
            "{gate:?}: at the least plan room ({high}) the early refusal wins"
        );
    }
}

/// One birth-deferred gap: its caller (`None` for a batch-wide
/// deferral) and reason.
type DeferredBirthGap = (Option<CallerId>, String);

/// [`doomed_segment_birth_refusals`] with the semantic resource room
/// optionally clamped first; returns the birth-unavailable reasons, the
/// birth-deferred reasons and the re-offer count. Without a clamp the
/// helper also pins the no-install, no-consume, no-witness controls.
/// Which early birth gate a pressure cell poses: segment doom (with
/// an optional successor backoff), an unhealthy session over a
/// resumable fallback segment, or the stuck bar over a barred
/// fallback segment with Q2's claim posed superseding (the next
/// incarnation the two-quantum fixture never mints).
#[derive(Clone, Copy, Debug)]
enum EarlyBirthGate {
    Doom(Option<u32>),
    Unhealthy,
    Stuck,
}

fn doomed_segment_birth_refusals_with(
    gate: EarlyBirthGate,
    clamp_room: Option<usize>,
) -> (Vec<String>, Vec<DeferredBirthGap>, usize) {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::{BirthKind, BootstrapReceipt, FallbackFence};

    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    let (mut scene, ingested_q1, attached, _grant) = prepared_birth_originals(1, false, false);
    let mut births = RetainedJointBirths::new();
    let (installed_q1, _) =
        decide_and_finish_births(&mut scene, &ingested_q1, &attached, &mut births);
    assert!(installed_q1 > 0, "Q1 installs, pinning a live table");
    // Apply registrations, then doom the feed's segment with the
    // same proof lineage Q2 will birth.
    scene.real.scene.coordinator.registry_mut().publish();
    let pid = std::process::id();
    let caller = scene
        .real
        .scene
        .coordinator
        .semantic_bindings()
        .find_by_image(scene.real.lane.domain(), image)
        .expect("Q1 bound the image")
        .caller();
    let files = vec![0u32];
    assert!(
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .rearm_image_for_reseed(image)
            > 0,
        "Q2 re-arms its key so the doomed birth forms"
    );
    let (ingested, proof) = drive_birth_quantum(&mut scene, pid, caller, &files, 3);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("Q2 prepared")
        .admissions()
        .next()
        .expect("Q2 admitted")
        .instance_key_for_test()
        .clone();
    let backoff = match gate {
        EarlyBirthGate::Doom(backoff) => backoff,
        EarlyBirthGate::Unhealthy | EarlyBirthGate::Stuck => None,
    };
    let doomed = BootstrapReceipt::scripted(proof, BirthKind::AttachObserved, 7, 0);
    // An unhealthy session gates a resumable segment: the health gate
    // alone refuses it. A stuck bar gates a barred fallback segment
    // with Q2's claim posed superseding: the bar alone refuses it
    // (same proof would be doom, unbarred would proceed).
    let resumable = matches!(gate, EarlyBirthGate::Unhealthy);
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_fallback_segment_for_test(&key, resumable, doomed);
    if resumable {
        scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .pose_session_unhealthy_for_test();
    }
    if matches!(gate, EarlyBirthGate::Stuck) {
        scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .pose_stuck_bar_for_test(&key);
        scene
            .real
            .scene
            .coordinator
            .pose_first_claim_superseding_for_test();
        // Controls: the posed claim supersedes the old receipt, the
        // stuck probe alone fires, and the same proof would not bar.
        let batch = scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .expect("Q2 prepared");
        let input = batch.admissions().next().expect("Q2 admitted");
        let superseding = *batch
            .claims()
            .next()
            .expect("Q2 claimed")
            .1
            .as_ref()
            .expect("the claim attests");
        assert!(
            superseding.reseed_supersedes(&doomed.proof()),
            "Stuck: the posed claim supersedes the old receipt"
        );
        assert!(
            !proof.reseed_supersedes(&doomed.proof()),
            "Stuck control: the original proof does not supersede"
        );
        let registry = scene.real.scene.coordinator.registry();
        assert!(
            registry.joint_reselect_stuck_barred(input, &superseding),
            "Stuck: the barred feed probes stuck-barred on the superseding proof"
        );
        assert!(
            !registry.joint_reselect_stuck_barred(input, &proof),
            "Stuck control: the same proof does not probe stuck-barred"
        );
        assert!(
            !registry.joint_reselect_segment_doomed(input, &superseding),
            "Stuck control: the superseding birth is not segment-doomed"
        );
        assert!(
            !registry.joint_reselect_unhealthy(input),
            "Stuck control: the session is healthy"
        );
    }
    if let Some(wait) = backoff {
        scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_fallback_fence_for_test(
                &proof,
                FallbackFence {
                    fence: 7,
                    chain: 1,
                    wait,
                },
            );
    }
    let installed_before: usize = scene.real.scene.coordinator.joint_births_installed() as usize;
    if let Some(room) = clamp_room {
        scene
            .real
            .scene
            .coordinator
            .registry()
            .clamp_semantic_resource_room_for_test(room);
    }
    let mut births = RetainedJointBirths::new();
    let h0 = scene.real.h0.clone();
    let publisher = NativePublisher::build();
    let consumed = std::cell::Cell::new(false);
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |offer, absence, input, binding, proof, adapter| {
                let candidate = offer.take();
                consumed.set(true);
                let (row, control, _) =
                    publisher.publish_stamped(&["0", "0"], attached.generation());
                let mut rows = NativeBirthRows { row, control };
                let mut owned = h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.validate_birth_candidate(io, &candidate, false)?;
                let witness = capture.finish_birth(
                    candidate, absence.as_ref(), input, binding, &attached, proof, adapter, &mut rows,
                )?;
                Ok(witness)
            },
        )
        .unwrap();
    assert_eq!(
        disposition.installed, 0,
        "{gate:?}: the doomed birth installs nothing"
    );
    assert!(
        !consumed.get(),
        "{gate:?}: the doomed birth never reaches native consume"
    );
    assert_eq!(
        scene.real.scene.coordinator.joint_births_installed() as usize,
        installed_before,
        "no install accumulates for the doomed birth"
    );
    assert_eq!(
        births.ready_for_test().count(),
        0,
        "no witness retains for the doomed birth"
    );
    let deferred = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT)
        .map(|gap| (gap.caller, gap.reason))
        .collect();
    let reasons = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .map(|gap| gap.reason)
        .collect();
    (reasons, deferred, disposition.reoffers.len())
}

/// Count published plus staged birth-unavailable gaps with one reason.
fn unavailable_gaps(scene: &JointScene, reason: &str) -> usize {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    let registry = scene.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    registry
        .gaps()
        .iter()
        .chain(staged.iter())
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT && gap.reason == reason)
        .count()
}
