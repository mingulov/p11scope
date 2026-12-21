
/// Keyrows follow-up (tier-3 I-1): a misaligned `C_SignInit` original
/// with a pending return keeps the named fail-closed path. The call may
/// still complete, so the original is not disposed.
#[test]
fn joint_machine_misaligned_sign_init_pending_keeps_named_end() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_error_return_keeps_fail_closed("C_SignInit", CkRv::PENDING.0);
}

/// Keyrows follow-up (tier-3 m-1): an unclaimable original whose own
/// observed return is an ordinary failure or a partial attribute result
/// is disposed with its call. The call still reduces as plain S1 with
/// its counted gap, but no `ClaimUnmatched` end is recorded, per-key
/// tracking continues and the following use gets its per-key row.
fn assert_unclaimable_original_allowed_return_disposes_and_keeps_tracking(name: &str, rv: u64) {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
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
            adapter.dispose_unclaimable_original(&victim),
            "{name} (rv {rv:#x}): an allowed return disposes its unclaimable original"
        );
        assert!(
            !adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "{name} (rv {rv:#x}): the disposed original is the misaligned call's own"
        );
    }
    fixture
        .scene
        .real
        .scene
        .coordinator
        .misalign_next_prepared_ordinal_for_test();
    let mut published = false;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => panic!(
                "{name} (rv {rv:#x}): the seal stopped the lane at {reason:?}; the disposed original must not become unmatched",
            ),
        }
    }
    assert!(
        published,
        "{name} (rv {rv:#x}): the quantum after the degradation publishes"
    );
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
    assert_ne!(
        fixture
            .machine
            .diagnostic_audit_for_test()
            .map(|audit| audit.0),
        Some(Some(
            crate::semantics_objects::journal::JournalGap::ClaimUnmatched
        )),
        "{name} (rv {rv:#x}): no ClaimUnmatched end is recorded"
    );
    let image = fixture.scene.real.h0.0.borrow().io.targets[&std::process::id()].1;
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((image.task_cookie, image.exec_id)),
        "{name} (rv {rv:#x}): per-key tracking continues for the image"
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
            "{name} (rv {rv:#x}): one counted gap names the call"
        );
        assert_eq!(
            retained[0].caller,
            Some(caller),
            "{name} (rv {rv:#x}): the gap names the tracked caller"
        );
    }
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
            "{name} (rv {rv:#x}): the tracked feed keeps Joint after the degradation"
        );
        assert!(
            !feed.fell_back() && !feed.degraded_loss(),
            "{name} (rv {rv:#x}): no segment ends at the misaligned call"
        );
    }
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before + 1,
        "{name} (rv {rv:#x}): the following use gets its per-key row"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "{name} (rv {rv:#x}): the lane never latches"
    );
}

/// Keyrows follow-up (tier-3 m-1): a misaligned `C_SignInit` original
/// with an ordinary failure is disposed with its call and the following
/// use keeps per-key tracking.
#[test]
fn joint_machine_misaligned_sign_init_ordinary_failure_keeps_tracking() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_allowed_return_disposes_and_keeps_tracking(
        "C_SignInit",
        CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
    );
}

/// Keyrows follow-up (tier-3 m-1): a misaligned `C_GetAttributeValue`
/// original with a partial attribute result is disposed with its call
/// and the following use keeps per-key tracking.
#[test]
fn joint_machine_misaligned_get_attributes_partial_keeps_tracking() {
    use pkcs11_types::CkRv;
    assert_unclaimable_original_allowed_return_disposes_and_keeps_tracking(
        "C_GetAttributeValue",
        CkRv::ATTRIBUTE_SENSITIVE.0,
    );
}

/// Keyrows follow-up (tier-3 I-A): the disposal gate names the removed
/// entry's own function. An admission and its retained original must
/// agree; a disagreement refuses disposal instead of removing another
/// call's identity.
#[test]
fn joint_unclaimable_original_disposal_refuses_a_function_mismatch() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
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
    let admitted_function = victim
        .journal_call_fingerprint()
        .expect("the admission names its call")
        .function;
    assert_eq!(
        admitted_function,
        crate::semantics_objects::journal::tests::function_id("C_SignInit"),
        "precondition: the admission names C_SignInit"
    );
    let adapter = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut();
    assert!(
        adapter.replace_open_function_for_test(
            invocation,
            crate::semantics_objects::journal::tests::function_id("C_GetAttributeValue"),
        ),
        "the retained original exists before the function change"
    );
    assert!(
        !adapter.dispose_unclaimable_original(&victim),
        "an original whose own function differs from the admission's is not disposed"
    );
    assert!(
        adapter
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "the refused disposal keeps the mismatched original"
    );
}

/// Keyrows follow-up (tier-3 M2): disposal requires the admission's
/// collected origin to equal the retained original's own. A misaligned
/// admission naming a different origin leaves the still-allowed
/// function's original in place, and the next seal ends named.
#[test]
fn joint_machine_misaligned_original_with_an_unequal_origin_is_not_disposed() {
    use crate::semantics_objects::journal::joint_driver::CollectedCallOrigin;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let api_before = fixture.api_returns_total();
    let reduced_before = fixture.reduced_for(0);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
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
        .next()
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
            adapter.replace_collected_origin_for_test(
                invocation,
                Some(CollectedCallOrigin::scripted(1)),
            ),
            "the retained original exists before the claim scan"
        );
        assert!(
            adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "precondition: the original is still retained"
        );
        assert!(
            !adapter.dispose_unclaimable_original(&victim),
            "an original whose collected origin differs from the admission is not disposed"
        );
        assert!(
            adapter
                .retained_starts_for_test()
                .iter()
                .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
            "the refused disposal keeps the original"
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
            Ok(crate::inventory_semantics::JointServiceProgress::Published) | Err(_) => break,
            Ok(_) => {}
        }
    }
    assert_eq!(
        fixture.api_returns_total(),
        api_before + 3,
        "the misaligned call and its following uses stay counted"
    );
    assert_eq!(
        fixture
            .machine
            .diagnostic_audit_for_test()
            .expect("the seal audit keeps its named failure")
            .0,
        Some(crate::semantics_objects::journal::JournalGap::ClaimUnmatched),
        "the retained original still ends the seal with the named gap"
    );
    assert_eq!(
        fixture.reduced_for(0),
        reduced_before,
        "the following use gets no per-key row"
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
        "per-key tracking ends for the image"
    );
}

/// Keyrows follow-up (tier-3 M3): a claimed original is never disposed;
/// the refusal keeps the fail-closed state instead of dropping it.
#[test]
fn joint_unclaimable_original_disposal_refuses_a_claimed_original() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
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
    let adapter = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut();
    adapter
        .attest_key(&victim)
        .expect("the exact call claims its original");
    assert!(
        !adapter.dispose_unclaimable_original(&victim),
        "a claimed original is never disposed"
    );
    assert!(
        adapter
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "the refused disposal keeps the claimed original"
    );
}

/// Keyrows follow-up (tier-3 M3): disposing an unclaimable original
/// whose END never landed records the terminal as expected-absent, so
/// the later END cannot taint the stream the disposal released.
#[test]
fn joint_unclaimable_original_disposal_records_a_missing_end_as_absent() {
    use crate::semantics_objects::journal::{
        JournalContradiction, JournalDisposition, JournalIngestItem,
    };
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let image = fixture.scene.real.h0.0.borrow().io.targets[&std::process::id()].1;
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
    let (_, end) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_SignInit", 2);
    {
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        assert!(
            adapter.clear_open_end_for_test(invocation),
            "the retained original's END is dropped for this branch"
        );
    }
    fixture
        .scene
        .real
        .scene
        .coordinator
        .misalign_next_prepared_ordinal_for_test();
    fixture.published_labeled("missing-end", None);
    let adapter = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut();
    assert!(
        !adapter
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "the missing-END original is disposed with its call"
    );
    let record = p11scope_ebpf_common::object_journal::decode_journal_record(
        &end,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
    )
    .expect("the fixture END decodes");
    assert_eq!(
        adapter.ingest_any(JournalIngestItem::Journal(record)),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "the late END is the expected-absent terminal"
    );
    assert!(
        !adapter.image_tainted_for_test((image.task_cookie, image.exec_id)),
        "the released stream is not tainted by its late END"
    );
}

/// Keyrows F4: an admission from an earlier H0 quantum whose retained
/// original is gone from `open` without a void is degraded per item.
/// The stop path clears every retained entry and records no void wipe,
/// so this absence is not an exactly voided claim; the claim scan keeps
/// the observed call as plain S1 and continues instead of latching the
/// whole semantic lane (owner "partial, never stop").
#[test]
fn joint_claim_retains_an_absent_original_without_a_void_as_s1() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let older = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let (ingested1, _proof, grant) = fixture.ingest_with_grant(raw1);
    assert!(
        ingested1.matches_admission(&older),
        "the first quantum owns the older admission"
    );
    // The second quantum leaves the older admission in an earlier H0
    // quantum; its exact retained entry is still open and unclaimed.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.collect_with_fault(&BirthFault);
    fixture.real.h0.0.borrow_mut().collected = Some(raw2);
    let _batch2 = fixture.real.tick();
    let raw2 = fixture
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .expect("the second tick returns the collected raw");
    let ingested2 = raw2
        .ingest(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.producers,
            &grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("the second quantum ingests: {reason:?}"));
    assert!(
        !ingested2.matches_admission(&older),
        "the older admission belongs to the earlier quantum"
    );
    {
        let adapter = fixture.real.scene.coordinator.joint_capture().adapter();
        assert!(
            ingested2.matches_retained_admission(&older, adapter),
            "the older admission still owns its exact retained entry"
        );
        assert!(
            !ingested2.admission_voided(&older, adapter),
            "no void has fenced the older admission"
        );
    }
    // The stop path clears every retained entry without raising the
    // void fence, so the original is gone while `voided_through` stays
    // zero.
    {
        let (adapter, model) = fixture.real.scene.coordinator.joint_capture_mut().parts();
        let _ = adapter.stop(model);
        assert_eq!(
            adapter.voided_through_for_test(),
            0,
            "the stop path removes retained entries without a void"
        );
        assert!(
            !ingested2.matches_retained_admission(&older, adapter),
            "the stopped journal retains no original"
        );
    }
    let persisted = fixture
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested2)
        .expect("an unvoided absent original degrades instead of refusing");
    assert_eq!(
        persisted, None,
        "the claim scan reaches the batch end after retaining the call"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let retained = prepared
        .admissions()
        .next()
        .expect("the retained admission stays prepared");
    assert!(retained.plain_s1(), "the observed call is kept as plain S1");
    assert_eq!(
        retained.plain_s1_cause(),
        Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unretained),
        "a gone original with no recorded void names the cause-neutral reason"
    );
    assert!(
        !ingested2.admission_voided(
            &older,
            fixture.real.scene.coordinator.joint_capture().adapter()
        ),
        "an absent original with no recorded void wipe is not a voided claim"
    );
    // M1: nothing is counted at the claim. The one gap is recorded only
    // when the call actually reduces as S1.
    let registry = fixture.real.scene.coordinator.registry();
    assert!(
        !registry
            .gaps()
            .iter()
            .chain(registry.staged_gaps_for_test().iter())
            .any(|gap| gap.reason.contains("claim_history_loss")),
        "a claim decision alone records no retained-S1 gap"
    );
    // M2: a rescan retries the same marked admission without refusing,
    // re-marking or counting it again. Rewind the claim cursor first so
    // the rescan reaches the retained-as-plain-S1 guard instead of
    // returning at the already-complete cursor.
    fixture
        .real
        .scene
        .coordinator
        .rewind_prepared_claims_for_test();
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .prepared_staging_progress(&fixture.real.lane)
            .map(|progress| progress.0),
        Some(0),
        "the rescan starts at the retained admission"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested2)
            .expect("a rescan of a retained admission degrades, never refuses"),
        None,
        "the marked admission is scanned again without a new claim"
    );
    let progress = fixture
        .real
        .scene
        .coordinator
        .prepared_staging_progress(&fixture.real.lane)
        .expect("the prepared batch stays pending");
    assert_eq!(
        (progress.0, progress.2),
        (progress.2, progress.2),
        "the rescan walked the retained admission to the batch end"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    assert_eq!(
        prepared
            .admissions()
            .next()
            .expect("the retained admission stays prepared")
            .plain_s1_cause(),
        Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unretained),
        "a rescan keeps the one retained cause"
    );
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .chain(
                fixture
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .staged_gaps_for_test()
                    .iter()
            )
            .any(|gap| gap.reason.contains("claim_history_loss")),
        "a rescan records no second retained-S1 gap"
    );
}

/// Keyrows F4 for the invocation-containment class: after a real void,
/// an older-quantum admission whose own original is still retained in
/// `open` (claimed, not yet converted) fails the unclaimed retained
/// match. It now degrades per item as plain S1 under the unclaimable
/// cause instead of refusing the whole semantic lane; the exact void
/// predicate stays false because the invocation is still present.
#[test]
fn joint_claim_retains_an_older_admission_with_a_retained_invocation_after_a_void() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    // Quantum 1: one ordinary call consumes history, so the real
    // ingest-break void below raises a nonzero fence.
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, _proof, grant) = fixture.ingest_with_grant(raw1);
    let claimed = claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(claimed.len(), 1, "the first call claims");
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    // The real ingest-break void fences the consumed history and wipes
    // every retained original; the next collect re-syncs above it.
    {
        let owner = fixture.real.scene.coordinator.joint_capture_mut();
        owner.adapter_mut().break_stream_for_test();
        assert!(
            owner
                .void_ingest_break()
                .expect("the test void fits its ledger"),
            "the broken stream raises one void fence"
        );
        assert!(
            owner.adapter().voided_through_for_test() > 0,
            "the real void raised its fence"
        );
    }
    // After the void a fresh quantum prepares an admission; its own
    // retained original is ingested and stays open, but claiming the
    // identity outside the batch leaves it unclaimable there.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let older = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let (ingested2, _proof, _grant2) = fixture.ingest_with_grant(raw2);
    assert!(
        ingested2.matches_admission(&older),
        "the post-void quantum owns the prepared admission"
    );
    {
        let owner = fixture.real.scene.coordinator.joint_capture_mut();
        owner
            .adapter_mut()
            .attest_key(&older)
            .expect("the open original claims");
        assert!(
            !ingested2.matches_retained_admission(&older, owner.adapter()),
            "a claimed original no longer matches as unclaimed"
        );
        assert_eq!(
            owner.adapter().retained_starts_for_test().len(),
            1,
            "the claimed original is still retained in `open`"
        );
    }
    // A newer quantum makes the prepared admission older than the
    // current one; its original is still present and claimed.
    fixture.push(pid, 0, "C_SignInit", 3);
    let raw3 = fixture.collect_with_fault(&BirthFault);
    fixture.real.h0.0.borrow_mut().collected = Some(raw3);
    let _batch3 = fixture.real.tick();
    let raw3 = fixture
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .expect("the third tick returns the collected raw");
    let ingested3 = raw3
        .ingest(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.producers,
            &grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("the later quantum ingests: {reason:?}"));
    assert!(
        !ingested3.matches_admission(&older),
        "the older admission belongs to the earlier quantum"
    );
    let persisted = fixture
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested3)
        .expect("an older unclaimable admission degrades instead of refusing");
    assert_eq!(
        persisted, None,
        "the claim scan reaches the batch end after retaining the call"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let retained = prepared
        .admissions()
        .next()
        .expect("the retained admission stays prepared");
    assert!(retained.plain_s1(), "the observed call is kept as plain S1");
    assert_eq!(
        retained.plain_s1_cause(),
        Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unclaimable),
        "a present but unclaimable original names the cause-neutral reason"
    );
    let adapter = fixture.real.scene.coordinator.joint_capture().adapter();
    assert!(
        !ingested3.matches_retained_admission(&older, adapter),
        "the claimed original is not an unclaimed retained match"
    );
    assert!(
        !ingested3.admission_voided(&older, adapter),
        "a retained invocation is not an exactly voided original"
    );
}
