
#[test]
fn seal_post_collection_reread_absorbs_without_void() {
    // A seal-time fault move outside a clean collection bracket is a
    // post-collection fault: the collected interval is proved by its
    // bracket, so the seal absorbs the move (re-baseline, trip the
    // absence chain) and converts instead of voiding staged proof.
    // No void bucket counts it: absorbs are not voids.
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
    // New history under a clean bracket; the seal-time cell moved
    // after the collection closed.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    let success = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("post-collection reread absorbs");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_reread, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(scene.adapter.audit.last_fault, Some(9));
    assert!(
        scene.adapter.audit.last_audit_failure.is_some(),
        "absorb still trips the absence chain"
    );
    assert_eq!(scene.adapter.voided_through_for_test(), 0);
}

#[test]
fn seal_between_collection_fault_absorbs_without_void() {
    // Chain twin of the reread absorb above: a fault that landed
    // between two collections (clean bracket, baseline behind) is
    // post-collection too, so the seal adopts the new era and
    // converts instead of voiding.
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
    let success = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("between-collection fault absorbs");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_chain, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(scene.adapter.audit.last_fault, Some(8));
    assert!(
        scene.adapter.audit.last_audit_failure.is_some(),
        "absorb still trips the absence chain"
    );
    assert_eq!(scene.adapter.voided_through_for_test(), 0);
}

#[test]
fn repeat_fault_observation_absorbs_silently() {
    // A second seal observing an already-absorbed fault era (stale
    // bracket, cell steady at the absorbed era) absorbs silently:
    // no void, no re-trip, no bucket.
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
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("first observation absorbs");
    let tripped = scene.adapter.audit.last_audit_failure;
    assert_eq!(scene.adapter.audit.last_fault, Some(9));
    scene.attest();
    let again = begin_bytes(1, 3, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let stale = scene.audit();
    let steady = ScriptedFaultCell::steady(9);
    let success = scene
        .adapter
        .seal(
            &mut scene.model,
            &stale,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &steady,
        )
        .expect("repeat observation absorbs");
    assert_eq!(success.prefix.settled().len(), 1);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorbs void nothing");
    assert_eq!(
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread
        ),
        (0, 0),
        "absorbs count no void bucket"
    );
    assert_eq!(scene.adapter.audit.last_audit_failure, tripped);
}

#[test]
fn seal_post_collection_absorb_counts_reread() {
    // Reread absorb counting: a seal-time fault move outside a clean
    // collection bracket absorbs and counts the reread absorb bucket
    // (diagnostic-only, outside the void sum); void buckets stay 0.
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
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("post-collection reread absorbs");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_reread, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(
        after.audit_fault_absorbed_reread, 1,
        "the reread absorb counts"
    );
    assert_eq!(
        after.audit_fault_absorbed_chain, 0,
        "no chain absorb happened"
    );
}

#[test]
fn seal_between_collection_absorb_counts_chain() {
    // Chain absorb counting: a fault that landed between two
    // collections absorbs and counts the chain absorb bucket;
    // the reread bucket stays 0.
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
    scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("between-collection fault absorbs");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorb voids nothing");
    assert_eq!(
        after.audit_fault_changed_chain, 0,
        "absorbs count no void bucket"
    );
    assert_eq!(
        after.audit_fault_absorbed_chain, 1,
        "the chain absorb counts"
    );
    assert_eq!(
        after.audit_fault_absorbed_reread, 0,
        "no reread absorb happened"
    );
}

#[test]
fn repeat_fault_observation_absorb_counts_once() {
    // An absorb counts a distinct fault move once (ruling R-C): a
    // second seal observing an already-absorbed fault era absorbs
    // silently (no void, no re-trip) and counts nothing new —
    // neither reread nor chain — even though it observes a stale
    // bracket against the pinned baseline.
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
    let reaudit = scene.audit();
    let moved = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("first observation absorbs");
    assert_eq!(
        scene
            .adapter
            .joint_void_diagnosis()
            .audit_fault_absorbed_reread,
        1,
        "the first absorb counts"
    );
    let tripped = scene.adapter.audit.last_audit_failure;
    scene.attest();
    let again = begin_bytes(1, 3, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene.prepare_claims();
    let frontier = scene.adapter.consumed_frontier();
    let stale = scene.audit();
    let steady = ScriptedFaultCell::steady(9);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &stale,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &steady,
        )
        .expect("repeat observation absorbs");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "absorbs void nothing");
    assert_eq!(
        after.audit_fault_absorbed_reread, 1,
        "the first absorb stays counted"
    );
    assert_eq!(
        after.audit_fault_absorbed_chain, 0,
        "the stale-bracket repeat counts nothing new"
    );
    assert_eq!(scene.adapter.audit.last_audit_failure, tripped);
}

#[test]
fn post_absorb_absence_birth_refuses_until_void() {
    // Absorb/rebirth interplay pin (fail-closed): an absorb trips the
    // absence chain without fencing, so an AbsenceAppearance birth for
    // a pre-absorb sighting refuses AbsenceUnproven until a later void
    // fences above the trip. The control birth below proves the same
    // rebirth works before the absorb; the absorb seal itself refuses
    // (its own trip vetoes its reconversion re-verify) and the later
    // birth refuses too. Whether the veto is the intended contract
    // awaits an owner ruling; this twin fixes the current refusal.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    // H3-loss void: fences every key without invalidating the stream.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.stream.consumed_through;
    // Control: the post-void rebirth births above the fence while no
    // absorb tripped past it.
    let mut other = AttestationFixture::new(image_default());
    let rebirth = scene
        .adapter
        .attest_key(&other.admit())
        .expect("fenced sibling rebirths");
    let control = SessionBirthGrant::scripted(
        rebirth,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    BootstrapReceipt::attest(&scene.adapter, &control).expect("rebirth births pre-absorb");
    // Post-void history, then a between-collection fault in the same
    // seal: the audit absorbs (tripping past the fence) and the seal's
    // own reconversion re-verify refuses the tripped chain.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let tripped_through = scene.adapter.stream.consumed_through;
    assert!(
        tripped_through > fence,
        "the absorb trips past the void fence"
    );
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let failure = scene
        .seal_at(&resume, 8)
        .expect_err("the absorb vetoes its own reconversion");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert_eq!(scene.adapter.audit.last_fault, Some(8));
    assert_eq!(
        scene.adapter.audit.last_audit_failure,
        Some(tripped_through),
        "the absorb trips the chain past the fence"
    );
    assert_eq!(
        scene.adapter.joint_void_diagnosis().void_audit,
        1,
        "the absorb voids nothing itself"
    );
    assert_eq!(
        scene
            .adapter
            .joint_void_diagnosis()
            .audit_fault_absorbed_chain,
        1,
        "the vetoing absorb counts its site"
    );
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        fence,
        "the absorb fences nothing"
    );
    // The veto persists for later births until a void fences above it.
    let vetoed = SessionBirthGrant::scripted(
        rebirth,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &vetoed),
        Err(BirthRefusal::AbsenceUnproven),
        "post-absorb rebirth refuses until the next void"
    );
}

#[test]
fn seal_huge_fault_cell_saturates_without_absorb() {
    // Saturation-guard symmetry: a seal-time cell reading above the u32
    // domain is a broken reader (production maps it to Saturated), so
    // the collection audit refuses FaultSaturated instead of letting
    // the absorb mistake the huge epoch for a post-collection move.
    // Mirrors the seal_in_audit guard on the domain leg.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct RawHugeCell(u64);
    impl FaultEpoch for RawHugeCell {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            Ok(self.0)
        }
    }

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
    let reaudit = scene.audit();
    let huge = RawHugeCell(u64::from(u32::MAX) + 1);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &huge,
        )
        .expect_err("a saturated cell voids");
    assert_eq!(failure.gap, JournalGap::FaultSaturated);
    assert!(
        scene.adapter.stream.stopped,
        "saturation stops the adapter like the domain leg"
    );
}

#[test]
fn seal_regressed_fault_cell_still_voids() {
    // Fail-closed twin of the absorbs above: a seal-time cell
    // reading below the pinned baseline is a broken reader (the
    // native cell never regresses), so the seal still voids.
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
    let frontier = scene.adapter.consumed_frontier();
    let reaudit = scene.audit();
    let regressed = ScriptedFaultCell::steady(5);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &regressed,
        )
        .expect_err("regressed cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
}

#[test]
fn seal_chain_plus_discard_voids_with_discard() {
    // Mixed chain + discard: a between-collection fault move must not
    // absorb across a reader-consumed discard. The discard is lost
    // history with its own named gap and fence; the absorb must deny
    // and the seal must void with Discarded (never Ok).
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
    reaudit.discarded_delta = 1;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus discard must not absorb");
    assert_eq!(failure.gap, JournalGap::Discarded);
    assert!(failure.fence.is_some(), "the discard void fences");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1, "the discard voids");
    assert_eq!(after.audit_discarded, 1, "the named discard bucket counts");
    assert_eq!(
        after.audit_fault_absorbed_chain, 0,
        "no chain absorb across a discard"
    );
    assert_eq!(
        after.audit_fault_absorbed_reread, 0,
        "no reread absorb across a discard"
    );
}

#[test]
fn seal_chain_plus_malformed_voids_with_malformed() {
    // Mixed chain + malformed: like the discard twin above, a
    // malformed record denies the chain absorb and voids with its
    // own named gap.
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
    reaudit.malformed_delta = 1;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus malformed must not absorb");
    assert_eq!(failure.gap, JournalGap::Malformed);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_malformed, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_chain_plus_counter_voids_with_counter() {
    // Mixed chain + counter: an unprovable counter denies the chain
    // absorb and voids with CounterUnprovable.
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
    reaudit.counter_error = true;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("chain plus counter must not absorb");
    assert_eq!(failure.gap, JournalGap::CounterUnprovable);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_counter_unprovable, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_h3_loss_voids_with_h3_loss() {
    // Mixed reread + H3 loss: a seal-time fault move must not absorb
    // across lost H3 history. The loss voids with H3Loss, fences at
    // the consumed watermark and acknowledges H0 below it.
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
    reaudit.h0_below = 8;
    reaudit.h3 = H3DispositionEvidence::scripted_loss(7);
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
        .expect_err("reread plus H3 loss must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert!(failure.fence.is_some(), "the H3 loss void fences");
    assert_eq!(
        failure.h3_voided,
        Some(8),
        "the void acknowledges H0 below the watermark"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 1);
    assert_eq!(after.audit_h3_loss, 1);
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}

#[test]
fn seal_reread_plus_h3_pending_refuses_without_void() {
    // Mixed reread + H3 pending: undisposed H3 history denies the
    // reread absorb and refuses with H3Pending (no void, no fence).
    // The frame keeps its staged custody: a clean retry seals the
    // same inputs, proving the first attempt converted nothing.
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
    reaudit.h0_below = 8;
    reaudit.h3 = H3DispositionEvidence::scripted_clean_pending(3, Some(4));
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
        .expect_err("reread plus H3 pending must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(failure.fence, None, "pending fences nothing");
    assert!(
        scene.adapter.audit.last_audit_failure.is_some(),
        "audit-level pending trips the absence chain (domain-level would not)"
    );
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.void_audit, 0, "pending voids nothing");
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
    // Custody retained: the same frontier seals once H3 disposes.
    let clean = scene.audit();
    scene
        .seal_explicit(
            &clean,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("kept inputs seal after H3 disposes");
}

#[test]
fn seal_reread_plus_h3_exhausted_stops() {
    // Mixed reread + H3 exhaustion: a dead H0 allocator denies the
    // absorb and stops the adapter (no future history certifies).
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
    reaudit.h3 = H3DispositionEvidence::scripted_exhausted();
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
        .expect_err("reread plus exhaustion must not absorb");
    assert_eq!(failure.gap, JournalGap::H3Exhausted);
    assert!(scene.adapter.stream.stopped, "exhaustion stops the adapter");
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(after.audit_fault_absorbed_chain, 0);
    assert_eq!(after.audit_fault_absorbed_reread, 0);
}
