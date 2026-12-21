
/// Keyrows F4 machine twin for the non-void class (Opus keyrows-n1-fix
/// I1 probe): the same stashed pre-break call whose retained original a
/// production image taint removes, with no void wipe at all. The lane
/// must keep running: the orphan reduces as plain S1 under the
/// cause-neutral unretained gap for its caller, the concurrent post-break
/// call still claims and publishes, and a later call still publishes.
#[test]
fn joint_machine_tainted_stashed_call_reduces_to_s1_and_lane_continues() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let _child_c = OwnedStoppedChild::new();
    let c = _child_c.id();
    let c_image = ImageIdentity {
        task_cookie: 73,
        exec_id: 0,
    };
    let orphan_caller = fixture.scene.real.bind(c, c_image, 0);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.scene.push(c, 0, "C_SignInit", 1);
    let mut raw = fixture.scene.collect_with_fault(&BirthFault);
    let first = {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        io.script.fail_cookie = Some(c_image.task_cookie);
        let first = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(first.calls().count(), 1, "the complete call ticks");
        assert!(
            first.awaiting_floor().is_some(),
            "the unadmitted call holds the H3 floor"
        );
        first
    };
    {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *h0;
        io.script.fail_cookie = None;
        let mut completed = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(completed.calls().count(), 1, "the retry admits the call");
        assert_eq!(stash_refresh_report(stash, &mut completed).1, 0);
        assert!(
            stash.min_outcome_position().is_some(),
            "the admitted call waits in the lane stash"
        );
    }
    let first = SemanticBatch::from_tick_report(
        fixture.scene.real.lane.domain(),
        first,
        Vec::new(),
        now_ns(),
    )
    .unwrap();
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        coordinator.stage_semantic_batch(first);
        coordinator
            .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
            .unwrap();
    }
    let grant = fixture
        .machine
        .retained_drain_grant_for_test()
        .expect("prime bound the drain grant");
    let ingested = raw
        .ingest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.scene.producers,
            grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("same original ingestion: {reason:?}"));
    assert_eq!(
        claim_and_finish(&mut fixture.scene, &ingested).len(),
        1,
        "the pre-break call claims"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let attached = fixture.scene.attached.as_ref().unwrap();
    let mut frame = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_ingested_quantum(ingested, &fixture.scene.producers, attached, &BirthFault)
        .unwrap_or_else(|(_, reason)| panic!("actual finished audit: {reason:?}"));
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    }
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::AwaitFutureInput),
            "the clean pending frame retires through the continuation"
        );
        let (retained, reason) = frame
            .finish_frame(&mut ports)
            .err()
            .expect("generic finish has no continuation authority");
        assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
        frame = retained;
        frame
            .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .unwrap_or_else(|(_, reason)| {
                panic!("the clean pending frame must retire: {reason:?}")
            });
    }
    let stranded: Vec<_> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| {
            (
                record.feed.staged_len(),
                record.feed.mode(),
                record.feed.segment_fence_for_test(),
            )
        })
        .collect();
    assert!(
        stranded
            .iter()
            .any(|feed| feed.0 == 1 && feed.1 == FeedMode::Joint && feed.2.is_none()),
        "one Joint feed holds the pending quantum's call: {stranded:?}"
    );
    // The production taint removes the stashed call's retained original
    // without any void wipe.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .taint_image_for_test((c_image.task_cookie, c_image.exec_id));
    let api_before = fixture.api_returns_total();
    let edge_calls_before = fixture.edge_calls_total();
    let direct_fallback_before = fixture.direct_fallback_total();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!(
                "the tainted stashed claim stopped the lane at {reason:?} ({:?}, staging {:?})",
                fixture.machine.latched_phase_label(),
                fixture.machine.staging_detail_for_test(),
            ),
        }
    }
    assert!(
        published,
        "the post-taint quantum publishes with the orphan retained as S1"
    );
    assert!(
        fixture.machine.disposition_reason().is_none()
            && fixture.machine.latched_phase_label().is_none(),
        "the lane never latches: {:?} / {:?}",
        fixture.machine.disposition_reason(),
        fixture.machine.latched_phase_label()
    );
    assert_eq!(
        fixture.api_returns_total(),
        api_before + 2,
        "the orphan is kept as plain S1 and the fresh call is delivered"
    );
    assert_eq!(
        fixture.edge_calls_total(),
        edge_calls_before + 3,
        "the pre-break call replays, the orphan reduces, and the fresh call replays"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_fallback_before + 1,
        "the orphan is counted once as S1-direct without Joint evidence"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let child = registry
        .instance_semantic_edges()
        .find(|record| record.caller == orphan_caller)
        .expect("the orphan's edge is retained");
    assert_eq!(
        child.api_returns,
        Some(1),
        "the orphan's observed call is kept"
    );
    assert_eq!(
        child.semantics.as_ref().map(|semantics| semantics.calls()),
        Some(1),
        "the orphan reduces exactly once"
    );
    assert_eq!(
        child.feed.mode(),
        FeedMode::S1Only,
        "the orphan's feed falls back for its queued call"
    );
    // The exact named gap: cause-neutral (no void), for the orphan's
    // caller, counted once. It is staged during apply and published by
    // the next pass.
    let registry = fixture.scene.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    let retained: Vec<_> = registry
        .gaps()
        .iter()
        .chain(staged.iter())
        .filter(|gap| {
            gap.subject == "Joint key operations unavailable; retained S1"
                && gap.reason.starts_with("joint_unretained_")
        })
        .collect();
    assert_eq!(
        retained.len(),
        1,
        "one counted cause-neutral gap names the retained call: {:?}",
        registry
            .gaps()
            .iter()
            .chain(staged.iter())
            .map(|gap| (gap.caller, &gap.subject, &gap.reason))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        retained[0].caller,
        Some(orphan_caller),
        "the gap names the orphan's caller"
    );
    assert_eq!(
        retained[0].reason, "joint_unretained_claim_history_loss",
        "the gap names the observed removal cause-neutrally"
    );
    assert!(
        !registry
            .gaps()
            .iter()
            .chain(staged.iter())
            .any(|gap| gap.reason == "joint_void_stashed_claim_history_loss"),
        "no void is named: the stream was never fenced"
    );
    // The lane keeps running after the degradation.
    let api_after_publish = fixture.api_returns_total();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    let mut published_again = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published_again = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!("the lane stopped after the taint: {reason:?}"),
        }
    }
    assert!(
        published_again,
        "the semantic lane keeps publishing after the taint"
    );
    assert_eq!(
        fixture.api_returns_total(),
        api_after_publish + 1,
        "the later call still applies"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// Keyrows follow-up (tier-3 review): an admission that cannot certify
/// its still-retained, unclaimed journal original (misaligned H0 here)
/// reduces as plain S1, and that exact original is disposed with the
/// call instead of being left for the key's next seal to find
/// unmatched. The lane must publish the counted gap beside the call it
/// names, seal the following call and keep per-key tracking.
#[test]
fn joint_machine_misaligned_unclaimed_original_keeps_tracking_after_next_seal() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let adapter_starts_before = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test()
        .len();
    let api_before = fixture.api_returns_total();
    let direct_before = fixture.direct_fallback_total();
    let reduced_before = fixture.reduced_for(0);
    let caller = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .expect("the prime retained one feed")
        .caller;
    // The second call reaches the claim step; its H0 ordinal no longer
    // names the retained original, so the claim scan retains the call
    // as plain S1 instead of claiming it.
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    fixture.reach_phase("Claiming");
    let victim = fixture
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("the second call is prepared")
        .clone();
    let invocation = victim
        .joint_resource_origin()
        .expect("the collected call names its H8 original")
        .invocation();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "precondition: the misaligned call's original is still retained"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .misalign_next_prepared_ordinal_for_test();
    fixture.published_labeled("misaligned-claim", None);
    assert_eq!(
        fixture.api_returns_total(),
        api_before + 1,
        "the misaligned call is kept as plain S1"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_before + 1,
        "the call reduces S1-direct without Joint evidence"
    );
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before,
        "the misaligned call carries no key identity"
    );
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert_eq!(
            adapter.retained_starts_for_test().len(),
            adapter_starts_before,
            "the exact unclaimed original is disposed with its call"
        );
        assert!(
            !adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "the disposed original is the misaligned call's own"
        );
    }
    // The one counted gap is published with the call it names, for the
    // tracked caller, under the cause-neutral unclaimable reason.
    {
        let registry = fixture.scene.real.scene.coordinator.registry();
        assert!(
            !registry
                .staged_gaps_for_test()
                .iter()
                .any(|gap| gap.reason == "joint_unclaimable_claim_history_loss"),
            "the gap publishes with its call instead of waiting for the next pass"
        );
        let retained: Vec<_> = registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats())
            .filter(|(gap, _)| gap.reason == "joint_unclaimable_claim_history_loss")
            .collect();
        assert_eq!(
            retained.len(),
            1,
            "one counted gap names the retained call: {:?}",
            registry
                .gaps()
                .iter()
                .map(|gap| (gap.caller, &gap.subject, &gap.reason))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            retained[0].0.subject, "Joint key operations unavailable; retained S1",
            "the gap keeps the Joint-unavailable subject"
        );
        assert_eq!(
            retained[0].0.caller,
            Some(caller),
            "the gap names the tracked caller"
        );
        assert_eq!(*retained[0].1, 1, "one retained call, counted once");
    }
    // The disposed original never reaches the seal as an unmatched
    // entry: the feed stays Joint instead of closing its segment.
    {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let feed = &registry
            .instance_semantic_edges()
            .next()
            .expect("the prime retained one feed")
            .feed;
        assert_eq!(
            feed.mode(),
            FeedMode::Joint,
            "the tracked feed keeps Joint after the degradation"
        );
        assert!(
            !feed.fell_back() && !feed.degraded_loss(),
            "no segment ends at the misaligned call"
        );
    }
    // The next quantum carries two calls. The test misalignment wrote
    // the next H0 ordinal into the degraded admission, so the first of
    // them is counted as an out-of-order return (it only advances H0
    // past that artifact); the second is the following call whose
    // claim and seal must survive the disposed original.
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!(
                "the next seal stopped the lane at {reason:?} ({:?}, {:?}); the disposed original must not become unmatched",
                fixture.machine.latched_phase_label(),
                fixture.machine.staging_detail_for_test(),
            ),
        }
    }
    assert!(published, "the quantum after the degradation publishes");
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before + 1,
        "the following call still gets per-key tracking"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the lane never latches"
    );
    let feed = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .expect("the prime retained one feed")
        .feed
        .mode();
    assert_eq!(
        feed,
        FeedMode::Joint,
        "the tracked process keeps its Joint feed"
    );
}

/// Keyrows follow-up (tier-3 B1): an unclaimable original of a function
/// that can change later call resolution (destroy, generate) is never
/// disposed. The call still reduces as plain S1 with its counted gap,
/// but the original stays, so the next seal ends per-key tracking with
/// the named `ClaimUnmatched` fallback and the following use gets no
/// per-key row.
fn assert_restricted_unclaimable_original_keeps_fail_closed(name: &str) {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::SealFailureDisposition;
    let mut fixture = MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &["C_CreateObject", name, "C_SignInit"],
        false,
    );
    fixture.prime(1);
    let api_before = fixture.api_returns_total();
    let direct_before = fixture.direct_fallback_total();
    let reduced_before = fixture.reduced_for(0);
    let caller = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .expect("the prime retained one feed")
        .caller;
    // The restricted call and two following calls ride the same quantum:
    // the first follow-up only advances H0 past the test misalignment,
    // and the extra position lets the audit prove the retained original
    // disposed so the seal ends named instead of waiting for history the
    // image can never accept.
    fixture.scene.push_object(std::process::id(), 0, name, 2);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.reach_phase("Claiming");
    let victim = fixture
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .find(|input| input.s1_facts().function == name)
        .expect("the second call is prepared")
        .clone();
    let invocation = victim
        .joint_resource_origin()
        .expect("the collected call names its H8 original")
        .invocation();
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        assert!(
            adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "{name}: precondition: the misaligned call's original is still retained"
        );
        assert!(
            !adapter.dispose_unclaimable_original(&victim),
            "{name}: a restricted function never disposes its unclaimable original"
        );
    }
    fixture
        .scene
        .real
        .scene
        .coordinator
        .misalign_next_prepared_ordinal_for_test();
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) | Err(_) => break,
            Ok(_) => {}
        }
    }
    assert_eq!(
        fixture.api_returns_total(),
        api_before + 3,
        "{name}: the misaligned call and its following uses stay counted"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_before + 1,
        "{name}: the unclaimable call reduces S1-direct without Joint evidence"
    );
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before,
        "{name}: neither call carries a key identity"
    );
    assert_eq!(
        fixture
            .machine
            .diagnostic_audit_for_test()
            .expect("the seal audit keeps its named failure")
            .0,
        Some(crate::semantics_objects::journal::JournalGap::ClaimUnmatched),
        "{name}: the next seal ends with the named ClaimUnmatched gap"
    );
    let image = fixture.scene.real.h0.0.borrow().io.targets[&std::process::id()].1;
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((image.task_cookie, image.exec_id)),
        "{name}: per-key tracking ends for the image"
    );
    {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let staged = registry.staged_gaps_for_test();
        let retained: Vec<_> = registry
            .gaps()
            .iter()
            .chain(staged.iter())
            .filter(|gap| gap.reason == "joint_unclaimable_claim_history_loss")
            .collect();
        assert_eq!(
            retained.len(),
            1,
            "{name}: one counted retained-S1 gap names the call"
        );
        assert_eq!(
            retained[0].caller,
            Some(caller),
            "{name}: the gap names the tracked caller"
        );
    }
    assert_eq!(
        crate::semantics_key_use::disposition_of(
            crate::semantics_objects::journal::JournalGap::ClaimUnmatched
        ),
        SealFailureDisposition::Fallback,
        "{name}: the named end is the fallback class"
    );
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before,
        "{name}: the following use gets no per-key row after the named end"
    );
}

/// Keyrows follow-up (tier-3 B1): misaligned destroy and generate
/// originals keep the named fail-closed path instead of being disposed.
#[test]
fn joint_machine_restricted_unclaimable_originals_keep_named_end() {
    for name in ["C_DestroyObject", "C_GenerateKey"] {
        assert_restricted_unclaimable_original_keeps_fail_closed(name);
    }
}

/// Keyrows follow-up (tier-3 R1/I-1): an unclaimable original whose
/// own observed return is a handle or session error, a pending return
/// or a general/device (ambiguous) error is never disposed. Those
/// classes can leave the binding behind at a reused handle or in a
/// closed session, or could still change state, so the original stays,
/// the next seal ends with the named `ClaimUnmatched` gap and the
/// following use gets no per-key row.
fn assert_unclaimable_original_error_return_keeps_fail_closed(name: &str, rv: u64) {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::SealFailureDisposition;
    let functions: &[&str] = if name == "C_SignInit" {
        &["C_CreateObject", "C_SignInit"]
    } else {
        &["C_CreateObject", name, "C_SignInit"]
    };
    let mut fixture = MachineScene::with_initial_files_and_functions(1, &[0], functions, false);
    fixture.prime(1);
    let api_before = fixture.api_returns_total();
    let direct_before = fixture.direct_fallback_total();
    let reduced_before = fixture.reduced_for(0);
    let caller = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .expect("the prime retained one feed")
        .caller;
    fixture
        .scene
        .push_object_with_rv(std::process::id(), 0, name, 2, rv);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 4);
    fixture.reach_phase("Claiming");
    let victim = fixture
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .find(|input| input.s1_facts().function == name)
        .expect("the second call is prepared")
        .clone();
    assert_eq!(
        victim.s1_facts().rv,
        rv,
        "{name}: the admission carries the posed return"
    );
    let invocation = victim
        .joint_resource_origin()
        .expect("the collected call names its H8 original")
        .invocation();
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        assert!(
            adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "{name} (rv {rv:#x}): precondition: the misaligned call's original is still retained"
        );
        assert!(
            !adapter.dispose_unclaimable_original(&victim),
            "{name} (rv {rv:#x}): a refused error class never disposes its unclaimable original"
        );
        assert!(
            adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "{name} (rv {rv:#x}): the refused disposal keeps the original"
        );
    }
    fixture
        .scene
        .real
        .scene
        .coordinator
        .misalign_next_prepared_ordinal_for_test();
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) | Err(_) => break,
            Ok(_) => {}
        }
    }
    assert_eq!(
        fixture.api_returns_total(),
        api_before + 3,
        "{name} (rv {rv:#x}): the misaligned call and its following uses stay counted"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_before + 1,
        "{name} (rv {rv:#x}): the unclaimable call reduces S1-direct without Joint evidence"
    );
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before,
        "{name} (rv {rv:#x}): neither call carries a key identity"
    );
    assert_eq!(
        fixture
            .machine
            .diagnostic_audit_for_test()
            .expect("the seal audit keeps its named failure")
            .0,
        Some(crate::semantics_objects::journal::JournalGap::ClaimUnmatched),
        "{name} (rv {rv:#x}): the next seal ends with the named ClaimUnmatched gap"
    );
    let image = fixture.scene.real.h0.0.borrow().io.targets[&std::process::id()].1;
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((image.task_cookie, image.exec_id)),
        "{name} (rv {rv:#x}): per-key tracking ends for the image"
    );
    {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let staged = registry.staged_gaps_for_test();
        let retained: Vec<_> = registry
            .gaps()
            .iter()
            .chain(staged.iter())
            .filter(|gap| gap.reason == "joint_unclaimable_claim_history_loss")
            .collect();
        assert_eq!(
            retained.len(),
            1,
            "{name} (rv {rv:#x}): one counted retained-S1 gap names the call"
        );
        assert_eq!(
            retained[0].caller,
            Some(caller),
            "{name} (rv {rv:#x}): the gap names the tracked caller"
        );
    }
    assert_eq!(
        crate::semantics_key_use::disposition_of(
            crate::semantics_objects::journal::JournalGap::ClaimUnmatched
        ),
        SealFailureDisposition::Fallback,
        "{name} (rv {rv:#x}): the named end is the fallback class"
    );
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before,
        "{name} (rv {rv:#x}): the following use gets no per-key row after the named end"
    );
}

/// Keyrows follow-up (tier-3 R1): a misaligned `C_SignInit` original
/// with a key-handle error keeps the named fail-closed path.
#[test]
fn joint_machine_misaligned_sign_init_handle_error_keeps_named_end() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_error_return_keeps_fail_closed(
        "C_SignInit",
        CkRv::KEY_HANDLE_INVALID.0,
    );
}

/// Keyrows follow-up (tier-3 R1): a misaligned `C_GetAttributeValue`
/// original with an object-handle error keeps the named fail-closed path.
#[test]
fn joint_machine_misaligned_get_attributes_handle_error_keeps_named_end() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_error_return_keeps_fail_closed(
        "C_GetAttributeValue",
        CkRv::OBJECT_HANDLE_INVALID.0,
    );
}

/// Keyrows follow-up (tier-3 R1): a misaligned original with a
/// session-handle error keeps the named fail-closed path.
#[test]
fn joint_machine_misaligned_session_error_keeps_named_end() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_error_return_keeps_fail_closed(
        "C_SignInit",
        CkRv::SESSION_HANDLE_INVALID.0,
    );
}

/// Keyrows follow-up (tier-3 I-1): a misaligned `C_SignInit` original
/// with a general error keeps the named fail-closed path. The ambiguous
/// class could still have changed state, so the original is not
/// disposed.
#[test]
fn joint_machine_misaligned_sign_init_general_error_keeps_named_end() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_error_return_keeps_fail_closed("C_SignInit", CkRv::GENERAL_ERROR.0);
}

/// Keyrows follow-up (tier-3 I-1): a misaligned `C_SignInit` original
/// with a device-removed error keeps the named fail-closed path.
#[test]
fn joint_machine_misaligned_sign_init_device_removed_keeps_named_end() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_error_return_keeps_fail_closed(
        "C_SignInit",
        CkRv::DEVICE_REMOVED.0,
    );
}
