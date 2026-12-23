
#[test]
fn seal_reread_plus_resource_voids_with_resource() {
    // Mixed reread + resource refusal: the refused collection denies
    // the absorb and voids with ResourceUnavailable.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.resource_refused = true;
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus resource must not absorb");
    assert_eq!(failure.gap, JournalGap::ResourceUnavailable);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_resource_unavailable, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_closure_refuses_without_void() {
    // Mixed reread + stale closure: a replaced endpoint set denies
    // the absorb and refuses with ClosureStale (no void).
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.closure_generation = reaudit.closure_generation.wrapping_add(1);
    let moved = ScriptedFaultCell::steady(8);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("reread plus stale closure must not absorb");
    assert_eq!(failure.gap, JournalGap::ClosureStale);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "stale closure voids nothing");
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_plus_saturation_stops_with_saturated() {
    // Chain-before-saturation priority: a between-collection move
    // must not shadow a broken seal-time reader. The saturation
    // stops the adapter with FaultSaturated (never FaultChanged,
    // never Ok).
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let saturated = ScriptedFaultCell::steady(u64::from(u32::MAX) + 1);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &saturated,
        )
        .expect_err("chain plus saturation must stop");
    assert_eq!(failure.gap, JournalGap::FaultSaturated);
    assert!(
        scene.adapter.stream.stopped,
        "saturation stops even with a moved chain"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_plus_h3_pending_carries_native_baseline() {
    // Mixed chain + H3 pending: a between-collection fault move
    // must not strand the frame on a stale pin. The seal refuses
    // with H3Pending (no void, no fence, no absorbs) but carries
    // the audited close into the pin, so the exact continuation
    // can qualify once the live H0 producer owns its floor.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.audit.last_fault, Some(7));
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    reaudit.h0_below = 8;
    reaudit.h3 = H3DispositionEvidence::scripted_clean_pending(3, Some(4));
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus H3 pending must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(failure.fence, None, "pending fences nothing");
    assert_eq!(
        scene.adapter.audit.last_fault,
        Some(8),
        "the verified chain close rides the pending refusal"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "pending voids nothing");
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
    // Custody retained: the same frontier seals at the carried
    // epoch once H3 disposes.
    let mut clean = scene.audit();
    clean.fault_before = 8;
    clean.fault_after = 8;
    scene
        .seal_explicit(
            &clean,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("kept inputs seal at the carried epoch");
}

#[test]
fn seal_chain_h3_loss_then_pending_carries_baseline() {
    // Loss-then-pending at the new epoch: a chain collection at 8/8
    // refused for real H3 loss voids with H3Loss (fence, ack, pin
    // stays 7); the next genuinely pending collection at 8/8 must
    // not stick on the stale pin. It refuses with H3Pending and
    // carries 8, so the continuation can qualify without waiting
    // for the watchdog.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.audit.last_fault, Some(7));
    // First quantum at the new epoch: real H3 loss.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let mut loss_audit = scene.audit();
    loss_audit.fault_before = 8;
    loss_audit.fault_after = 8;
    loss_audit.h0_below = 8;
    loss_audit.h3 = H3DispositionEvidence::scripted_loss(7);
    let loss = scene
        .seal_explicit(
            &loss_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus H3 loss must void");
    assert_eq!(loss.gap, JournalGap::H3Loss);
    assert!(loss.fence.is_some(), "the loss void fences");
    assert_eq!(loss.h3_voided, Some(8));
    assert_eq!(
        scene.adapter.audit.last_fault,
        Some(7),
        "the loss void leaves the native pin for the pending carry"
    );
    // Second quantum at the same epoch: genuinely pending H3 with
    // a retained floor below the watermark.
    scene.attest();
    let again = begin_bytes(1, 3, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene.prepare_claims();
    let frontier2 = scene.adapter.consumed_frontier();
    let mut pending_audit = scene.audit();
    pending_audit.fault_before = 8;
    pending_audit.fault_after = 8;
    pending_audit.h0_below = 8;
    pending_audit.h3 = H3DispositionEvidence::scripted_clean_pending(7, Some(4));
    let pending = scene
        .seal_explicit(
            &pending_audit,
            &bootstrap,
            frontier2,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus H3 pending must not absorb");
    assert_eq!(pending.gap, JournalGap::H3Pending);
    assert_eq!(pending.fence, None, "pending fences nothing");
    assert_eq!(
        scene.adapter.audit.last_fault,
        Some(8),
        "the pending refusal carries the verified chain close"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.audit_h3_loss, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_h3_pending_distinguishes_later_reread_from_stale_bracket() {
    // Later-reread vs stale-bracket twins for the pending carry: the
    // seal-time cell reads 9 while the audited bracket is 8/8. A
    // forward bracket from pin 7 carries 8 into the pending refusal
    // (H3Pending, no fence, no ack, no absorbs); a stale bracket
    // behind pin 9 keeps its FaultChanged void (fence, one void, pin
    // stays 9). The steady-cell twins above cannot tell these apart.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    for (pin, gap, carried) in [
        (7, JournalGap::H3Pending, 8),
        (9, JournalGap::FaultChanged, 9),
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        scene
            .seal(&bootstrap)
            .expect("clean seal pins the baseline");
        assert_eq!(scene.adapter.audit.last_fault, Some(7));
        if pin == 9 {
            // Advance the pin past the bracket under test: a clean
            // 9/9 collection absorbs the post-collection move.
            scene.attest();
            let advance = begin_bytes(1, 2, create, 0);
            scene.ingest(&advance);
            scene.ingest(&end_bytes(&advance, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
            scene
                .seal_at(&bootstrap, 9)
                .expect("clean 9/9 absorbs to pin 9");
            assert_eq!(scene.adapter.audit.last_fault, Some(9));
        }
        scene.attest();
        let next = begin_bytes(1, 3, create, 0);
        scene.ingest(&next);
        scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
        scene.prepare_claims();
        let frontier = scene.adapter.consumed_frontier();
        let mut reaudit = scene.audit();
        reaudit.fault_before = 8;
        reaudit.fault_after = 8;
        reaudit.h0_below = 8;
        reaudit.h3 = H3DispositionEvidence::scripted_clean_pending(3, Some(4));
        let before = scene.adapter.joint_void_diagnosis();
        // The seal-time reread lands after the audited close: only
        // the audited bracket decides forward vs stale.
        let cell = ScriptedFaultCell::steady(9);
        let failure = scene
            .adapter
            .seal(
                &mut scene.model,
                &reaudit,
                &bootstrap,
                frontier,
                &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(
                    &bootstrap,
                )),
                &cell,
            )
            .expect_err("chain plus pending with a later reread must refuse");
        assert_eq!(failure.gap, gap, "pin {pin} with seal reread 9");
        assert_eq!(failure.h3_voided, None, "neither arm acknowledges H3");
        assert_eq!(
            scene.adapter.audit.last_fault,
            Some(carried),
            "pin {pin} carries its own close"
        );
        let after = scene.adapter.joint_void_diagnosis();
        if pin == 7 {
            assert_eq!(failure.fence, None, "forward pending fences nothing");
            assert_eq!(after.void_audit, before.void_audit, "pending voids nothing");
            assert_eq!(
                after.audit_fault_absorbed_chain, before.audit_fault_absorbed_chain,
                "the carry absorbs nothing"
            );
            assert_eq!(
                after.audit_fault_absorbed_reread, before.audit_fault_absorbed_reread,
                "the carry absorbs nothing"
            );
        } else {
            assert!(
                failure.fence.is_some(),
                "the stale bracket keeps its void fence"
            );
            assert_eq!(
                after.void_audit,
                before.void_audit + 1,
                "the stale bracket voids once"
            );
            assert_eq!(
                after.audit_fault_changed_chain,
                before.audit_fault_changed_chain + 1,
                "the stale bracket counts its chain site"
            );
            assert_eq!(
                after.audit_fault_absorbed_chain, before.audit_fault_absorbed_chain,
                "the stale void absorbs nothing"
            );
            assert_eq!(
                after.audit_fault_absorbed_reread, before.audit_fault_absorbed_reread,
                "the stale void absorbs nothing"
            );
        }
    }
}

#[test]
fn void_wiped_wrong_descriptor_end_taints() {
    // Mismatched late END after a global void wipe: the release
    // excuses the missing BEGIN (loss of model continuity), never a
    // contradicting function. A separately valid END for another
    // descriptor is independent mismatch evidence and must taint
    // with EndBeginMismatch, like the retained-BEGIN path does.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let sign = function_id("C_Sign");
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, sign, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let foreign = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
        "a wrong-descriptor END after a wipe must contradict, not dispose"
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the function mismatch must taint the image"
    );
    let diagnosis = scene.adapter.contradiction_diagnosis();
    assert_eq!(
        diagnosis.end_begin_mismatch, 1,
        "the mismatch counts its own telemetry"
    );
    assert_eq!(
        diagnosis.terminal_before_begin, 0,
        "no TerminalBeforeBegin excuse for a mismatching END"
    );
}

#[test]
fn scoped_wipe_wrong_descriptor_end_taints() {
    // Scoped twin of the global wrong-descriptor twin above: a
    // watchdog-scoped wipe releases the BEGIN the same way, so a
    // wrong-descriptor late END must still taint.
    use super::joint_driver::JointVoidScope;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut harness = OwnerHarness::new(image_default());
    let sign = function_id("C_Sign");
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, sign, 0);
    let proof = harness.attest();
    harness.ingest(&begin);
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(harness.owner.void_ingest_break(), Ok(true));
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped)
    );
    let foreign = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        harness.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
        "a wrong-descriptor END after a scoped wipe must contradict"
    );
    assert!(
        harness.owner.adapter().image_refused((COOKIE, EXEC)),
        "the scoped mismatch must taint the image"
    );
}

#[test]
fn audit_void_gaps_cover_every_void_arm_gap_in_order() {
    // The drain's gap order is load-bearing: it drives disclosure
    // and parallels the coordinator baseline. It must name exactly
    // the seven reject_audit void gaps, in brief order.
    assert_eq!(
        AUDIT_VOID_GAPS,
        [
            JournalGap::FaultChanged,
            JournalGap::H3Loss,
            JournalGap::Discarded,
            JournalGap::Malformed,
            JournalGap::CounterUnprovable,
            JournalGap::FaultUnreadable,
            JournalGap::ResourceUnavailable,
        ]
    );
}

#[test]
fn object_journal_clean_seal_counts_no_audit_void() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy twin: a seal that passes on a clean audit voids nothing
    // and counts no audit void. Setup mirrors the healthy creation in
    // object_journal_start_terminal_matrix.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("healthy seal passes");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.void_audit, after.break_dispose, after.break_ingest),
        (0, 0, 0),
        "a clean seal counts no voids of any kind"
    );
}

#[test]
fn object_journal_void_diagnosis_counts_per_key_states() {
    // Per-key gauges: a fresh adapter counts zero keys in every state;
    // after one key is attested, refused and image-tainted (never
    // sealed), it counts one total, one refused, one tainted and one
    // pending (no pinned bootstrap).
    let mut scene = Scene::new(image_default());
    let empty = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (
            empty.keys_total,
            empty.keys_refused,
            empty.keys_tainted,
            empty.keys_pending
        ),
        (0, 0, 0, 0),
        "a fresh adapter holds no keys"
    );
    let image = (scene.fixture.image.task_cookie, scene.fixture.image.exec_id);
    let _ = scene.attest();
    let populated = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (
            populated.keys_total,
            populated.keys_refused,
            populated.keys_tainted,
            populated.keys_pending
        ),
        (1, 0, 0, 1),
        "an attested-but-unsealed key pends"
    );
    let _ = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::empty(),
        true,
        JournalGap::Malformed,
    );
    scene
        .adapter
        .taint_image(image, TaintCause::SightingFailure);
    let marked = scene.adapter.joint_void_diagnosis();
    assert_eq!(marked.keys_total, 1, "refusal and taint keep the key");
    assert_eq!(marked.keys_refused, 1, "the refused key counts");
    assert_eq!(
        marked.keys_tainted, 1,
        "a key of a tainted image counts as tainted"
    );
    assert_eq!(marked.keys_pending, 1, "an unsealed key still pends");
}

#[test]
fn object_journal_void_carry_adopts_all_counters() {
    // Retirement carry: adopting a counter snapshot moves all event
    // counters (Task 0 five plus the scope-round audit split, the
    // absorb split and the feed-ended count); the per-key gauges
    // recompute from this owner's own (empty) retained state instead
    // of being carried.
    let mut scene = Scene::new(image_default());
    let carried = JointVoidCounts {
        break_dispose: 3,
        break_ingest: 5,
        void_audit: 7,
        void_resync: 11,
        seal_below_fence: 13,
        audit_fault_changed_chain: 17,
        audit_fault_changed_reread: 19,
        audit_h3_loss: 23,
        audit_discarded: 29,
        audit_malformed: 31,
        audit_counter_unprovable: 37,
        audit_fault_unreadable: 41,
        audit_resource_unavailable: 43,
        audit_fault_absorbed_chain: 53,
        audit_fault_absorbed_reread: 59,
        voids_ended_joint_feed: 47,
    };
    scene.adapter.carry_joint_void_counts(&carried);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (
            after.break_dispose,
            after.break_ingest,
            after.void_audit,
            after.void_resync,
            after.seal_below_fence
        ),
        (3, 5, 7, 11, 13),
        "the carry adopts every Task 0 event counter"
    );
    assert_eq!(
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.audit_h3_loss,
            after.audit_discarded,
            after.audit_malformed,
            after.audit_counter_unprovable,
            after.audit_fault_unreadable,
            after.audit_resource_unavailable,
            after.audit_fault_absorbed_chain,
            after.audit_fault_absorbed_reread,
            after.voids_ended_joint_feed,
        ),
        (17, 19, 23, 29, 31, 37, 41, 43, 53, 59, 47),
        "the carry adopts every scope-round event counter"
    );
    assert_eq!(
        (
            after.keys_total,
            after.keys_refused,
            after.keys_tainted,
            after.keys_pending
        ),
        (0, 0, 0, 0),
        "gauges recompute from the new owner's empty state"
    );
}

#[test]
fn object_journal_linked_resync_fence_admits_only_post_fence_births() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A linked lane re-syncs after an unlocalized raw disposal only
    // above a fence on the consumed history. Pre-loss keys stay
    // refused; a new key's birth at the fence attests and seals,
    // and a birth strictly below the fence refuses.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let lost_through = scene.adapter.stream.consumed_through;
    assert!(lost_through >= 2, "the pre-loss history was consumed");
    let failure = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::empty(),
        true,
        JournalGap::Malformed,
    );
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(scene.adapter.stream.invalidated);
    assert!(scene.adapter.proof_refused_for_test(y_proof));

    // The real re-sync on the linked producers fences exactly the
    // consumed history.
    let producers = scene.producers();
    assert!(producers.journal_linked());
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    let resolved = scene.adapter.resolve_birth_cut(&cut, &producers);
    assert!(
        resolved.is_ok(),
        "the linked lane re-syncs: {:?}",
        resolved.err()
    );
    assert!(!(scene.adapter.stream.invalidated || scene.adapter.stream.stream_broken));
    assert_eq!(
        *scene.adapter.stream.voided_through, lost_through,
        "the fence is exactly the consumed history"
    );

    // A new key's history above the fence.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    assert!(!scene.adapter.proof_refused_for_test(x_proof));
    // Strictly below the fence refuses.
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                x_proof,
                BirthKind::ExecMarker,
                lost_through - 1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::BelowVoidFence)
    );
    // Exactly at the fence, an exec birth (first seen above the
    // cut) attests and seals the new history.
    let resume = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            x_proof,
            BirthKind::ExecMarker,
            lost_through,
            scene.closure_generation(),
        ),
    )
    .expect("a post-fence birth attests");
    let success = scene.seal(&resume).expect("a post-fence birth seals");
    assert_eq!(success.prefix.settled().len(), 1);

    // The pre-loss key stays refused at the seal.
    let y_bootstrap = BootstrapReceipt::scripted(
        y_proof,
        BirthKind::AbsenceAppearance,
        lost_through,
        scene.closure_generation(),
    );
    let refused = scene
        .seal(&y_bootstrap)
        .expect_err("a pre-loss key never seals after the re-sync");
    assert_eq!(refused.gap, JournalGap::DomainTainted);
}

/// F16 residual (review item 5): the userspace journal re-checks
/// every kind-7 wire cell with the same classifiers. Forged VALUE
/// cells with an out-of-range (13) or zero code recheck to
/// Unsupported with no retained value; the healthy code
/// establishes; an unknown kind stays excluded however its
/// status reads.
#[test]
fn object_journal_parameter_set_forged_cells_recheck_unsupported() {
    let unsupported = AttrObservation::classified(
        Some(SafeAttributeKind::ParameterSet),
        QueryStatus::Unsupported,
        None,
    );
    assert_eq!(
        attribute_cell(7, 1, 13),
        unsupported,
        "a forged (7,1,13) cell rechecks unsupported"
    );
    assert_eq!(
        attribute_cell(7, 1, 0),
        unsupported,
        "a forged (7,1,0) cell rechecks unsupported"
    );
    assert_eq!(
        attribute_cell(7, 1, 2),
        AttrObservation::classified(
            Some(SafeAttributeKind::ParameterSet),
            QueryStatus::Established,
            Some(FieldValue::Scalar(2)),
        ),
        "the healthy (7,1,2) cell establishes"
    );
    assert_eq!(
        attribute_cell(8, 1, 2).status(),
        QueryStatus::Excluded,
        "an unknown kind retains nothing"
    );
}

/// R2 new-site: the wire→journal curve mapping is exact on all
/// seven codes — the three secp codes plus the four
/// Montgomery/Edwards codes. Swapping two codes must fail here,
/// not surface as a mislabeled curve downstream.
#[test]
fn object_journal_curve_codes_map_to_exact_curves() {
    use p11scope_ebpf_common::object_policy::SafeCurve;
    for (code, curve, name) in [
        (1u16, SafeCurve::Secp256r1, "secp256r1"),
        (2u16, SafeCurve::Secp384r1, "secp384r1"),
        (3u16, SafeCurve::Secp521r1, "secp521r1"),
        (4u16, SafeCurve::X25519, "x25519"),
        (5u16, SafeCurve::X448, "x448"),
        (6u16, SafeCurve::Ed25519, "ed25519"),
        (7u16, SafeCurve::Ed448, "ed448"),
    ] {
        assert_eq!(
            attribute_cell(6, 1, code),
            AttrObservation::classified(
                Some(SafeAttributeKind::EcParams),
                QueryStatus::Established,
                Some(FieldValue::Curve(curve)),
            ),
            "wire curve code {code} decodes to {name}"
        );
    }
    assert_eq!(
        attribute_cell(6, 1, 8).status(),
        QueryStatus::Unsupported,
        "an out-of-range curve code retains nothing"
    );
}

/// Controller KEYMETA-T1 rulings 2026-11-16, ruling 2: the
/// journal carries the wire TRUNCATED bit beside the retained
/// first eight cells, so promotion records a template beyond
/// eight slots. Without the bit the list decodes untruncated.
#[test]
fn object_journal_attribute_list_carries_wire_truncated_bit() {
    fn list(flags: u8) -> [u8; 36] {
        let mut list = [0u8; 36];
        for index in 0..8 {
            list[4 * index] = 1;
            list[4 * index + 1] = 1;
            list[4 * index + 2] = 4;
        }
        list[32] = 8;
        list[33] = flags;
        list
    }
    let complete = attribute_list(&list(0x01)).expect("inspected list decodes");
    assert!(
        !complete.truncated(),
        "no truncation bit, no truncation recorded"
    );
    let truncated = attribute_list(&list(0x03)).expect("inspected list decodes");
    assert!(
        truncated.truncated(),
        "the wire TRUNCATED bit is carried to promotion"
    );
}

/// Fix round 4 (t3 M3): the journal carries the wire
/// HEADER_READ_FAILURE and INVALID_SPAN bits beside the retained
/// cells, so promotion names partly-read templates. Without
/// either bit the list decodes fully read.
#[test]
fn object_journal_attribute_list_carries_wire_partly_read_bits() {
    fn list(flags: u8) -> [u8; 36] {
        let mut list = [0u8; 36];
        for index in 0..8 {
            list[4 * index] = 1;
            list[4 * index + 1] = 1;
            list[4 * index + 2] = 4;
        }
        list[32] = 8;
        list[33] = flags;
        list
    }
    let clean = attribute_list(&list(0x01)).expect("inspected list decodes");
    assert!(!clean.partly_read(), "no failure bit, fully read");
    let header = attribute_list(&list(0x05)).expect("inspected list decodes");
    assert!(
        header.partly_read(),
        "HEADER_READ_FAILURE is carried to promotion"
    );
    let mut span = [0u8; 36];
    span[33] = 0x08;
    let refused = attribute_list(&span).expect("a refused span still decodes");
    assert!(
        refused.partly_read(),
        "INVALID_SPAN is carried to promotion"
    );
    assert!(!refused.truncated(), "a refused span is not a truncation");
}
