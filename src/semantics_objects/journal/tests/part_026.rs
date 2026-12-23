
#[test]
fn object_journal_quarantine_end_permanent_taint_mints_on_post_fence_create() {
    // Quarantine-end (image-level taint vs object-level proof): a
    // fault void fences the tracked key without dooming it, then a
    // genuine post-void contradiction (an END without a BEGIN)
    // taints the image permanently. A bare post-fence Sign still
    // refuses without minting, but a post-fence creation stages
    // (ingest admits establishing calls for fenced blocked
    // images) and mints a fresh incarnation: the old incarnation
    // ends at the mint, the taint lifts, the fresh birth at the
    // fence tracks in its own domain. The old proof keeps
    // refusing and below-fence births keep refusing: nothing
    // before the fence is re-proved.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = scene.adapter.stream.consumed_through;
    // Genuine post-void contradiction: an END for a never-begun
    // invocation taints permanently (no void-release record).
    let ghost = begin_bytes(9, 9, create, 0);
    assert_eq!(
        scene.ingest(&end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90)),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "an END without a BEGIN contradicts"
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the contradiction taints the image"
    );
    // A bare Sign refuses without minting: uses never end the
    // quarantine.
    let sign = begin_bytes(9, 10, function_id("C_Sign"), 0);
    assert_eq!(
        scene.ingest(&sign),
        JournalDisposition::Refused,
        "uses still refuse on a tainted image"
    );
    let admitted = scene.fixture.admit_function("C_Sign");
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "a bare Sign never mints past a permanent taint"
    );
    assert_eq!(scene.adapter.domains.keys.len(), 1, "no mint without new proof");
    // A post-fence creation stages and mints.
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::BeginAdmitted,
        "establishing calls stage for a fenced blocked image"
    );
    assert_eq!(
        scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60)),
        JournalDisposition::EndStaged,
        "their terminals stage too"
    );
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a permanent taint");
    assert_ne!(
        reborn.key, proof.key,
        "quarantine-end mints a fresh incarnation, never the blocked key"
    );
    assert_ne!(
        reborn.domain(),
        proof.domain(),
        "the incarnation tracks its own model domain"
    );
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let counts = scene.adapter.joint_reentry_counts();
    assert_eq!(
        counts.quarantine_ends, 1,
        "one quarantine ended on new proof"
    );
    assert_eq!(counts.incarnations, 1, "the mint counts as an incarnation");
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the void");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the ended proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainEnded);
    let low = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &low),
        Err(BirthRefusal::BelowVoidFence),
        "nothing before the fence is re-proved"
    );
}

#[test]
fn object_journal_quarantine_end_capable_doom_mints_on_post_fence_create() {
    // Quarantine-end past a capable doom: a void dooms the tracked
    // key on negative evidence grounded in a capable frame (a
    // non-exit abandonment), which the death rule never mints
    // past. A post-fence creation mints a fresh incarnation that
    // tracks in its own domain; the doomed proof keeps refusing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "the void dooms the key on negative evidence"
    );
    let fence = scene.adapter.stream.consumed_through;
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a capable doom");
    assert_ne!(
        reborn.key, proof.key,
        "quarantine-end mints a fresh incarnation, never the doomed key"
    );
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        1,
        "one quarantine ended on new proof"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the void");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

/// A capable doom plus a void, then one post-fence pair: a use (a
/// staged `C_DestroyObject`, which proves nothing) and new object
/// proof (`C_CreateObject`), attested in stream order (`use_first`:
/// the use executed first). Returns the use's attribution under the
/// creation's key, both claim incarnations (use, creation), and the
/// quarantine-end count.
fn quarantine_end_stream_order(use_first: bool) -> (CallAttribution, (u32, u32), u64) {
    let (scene, used, reborn, fence) = quarantine_end_stream_scene(use_first);
    let destroy = function_id("C_DestroyObject");
    let entry = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.begin_ordinal > fence && entry.function == destroy)
        .expect("post-void staged use");
    let live = scene.adapter.live_keys_for_image(entry.image);
    let attribution = scene
        .adapter
        .attribute_call(reborn.key, &shape_of_entry(entry), &live);
    (
        attribution,
        (used.key.incarnation, reborn.key.incarnation),
        scene.adapter.joint_reentry_counts().quarantine_ends,
    )
}

/// The scene of [`quarantine_end_stream_order`]: the adapter after
/// both attestations, the use's and the creation's claim proofs, and
/// the void's fence.
fn quarantine_end_stream_scene(
    use_first: bool,
) -> (Scene, JournalDomainProof, JournalDomainProof, u64) {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let outer = begin_bytes(1, 2, function_id("C_GetAttributeValue"), 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.stream.consumed_through;
    let destroy = function_id("C_DestroyObject");
    let mut gone = begin_bytes(1, 3, destroy, 0);
    put_u64(&mut gone, 88, 0x9090_9090_9090_9090);
    gone[126] = 1;
    scene.ingest(&gone);
    scene.ingest(&end_bytes(&gone, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 70));
    let second = begin_bytes(1, 4, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let staged_event = |scene: &Scene, function: u32| {
        scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence && entry.function == function)
            .and_then(|entry| entry.end)
            .expect("post-void staged call")
            .end
            .payload_base()
            .event
    };
    let creation = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event(&scene, create));
    let usage = scene
        .fixture
        .admit_original_event("C_DestroyObject", staged_event(&scene, destroy));
    let (used, reborn) = if use_first {
        let used = scene.adapter.attest_key(&usage).expect("the use attests");
        let reborn = scene
            .adapter
            .attest_key(&creation)
            .expect("new proof attests");
        (used, reborn)
    } else {
        let reborn = scene
            .adapter
            .attest_key(&creation)
            .expect("new proof attests");
        let used = scene.adapter.attest_key(&usage).expect("the use attests");
        (used, reborn)
    };
    (scene, used, reborn, fence)
}

/// The staging rule's predicate, both stream orders: only a claim on
/// the dead predecessor while a later incarnation is live is the
/// predecessor's; the live successor's own claims (the creation,
/// and a use after it) never are.
#[test]
fn object_journal_predecessor_claimed_only_below_a_live_successor() {
    let (scene, used, reborn, _) = quarantine_end_stream_scene(true);
    assert_eq!(
        (
            scene.adapter.predecessor_claimed(&used),
            scene.adapter.predecessor_claimed(&reborn),
        ),
        (true, false),
        "a use before the proof is the predecessor's; the proof is the successor's"
    );
    let (scene, used, reborn, _) = quarantine_end_stream_scene(false);
    assert_eq!(
        (
            scene.adapter.predecessor_claimed(&used),
            scene.adapter.predecessor_claimed(&reborn),
        ),
        (false, false),
        "after the proof, every claim is the live successor's"
    );
}

/// Fail closed without a predecessor relation: retiring (or
/// releasing) the successor's own admission under its own proof
/// reports `Orphaned` and refuses, so the caller fails the step
/// instead of mis-filing the successor's call under the predecessor.
/// (Direct-admit poses never match staged originals token-wise, so
/// the entry-touching orphan arms live at the staging seam; this arm
/// returns before consulting any entry.)
#[test]
fn object_journal_predecessor_retire_without_predecessor_fails_closed() {
    let (mut scene, _, reborn, fence) = quarantine_end_stream_scene(true);
    assert!(!scene.adapter.predecessor_claimed(&reborn));
    let create = function_id("C_CreateObject");
    let event = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.begin_ordinal > fence && entry.function == create)
        .and_then(|entry| entry.end)
        .expect("post-void staged call")
        .end
        .payload_base()
        .event;
    let creation = scene.fixture.admit_original_event("C_CreateObject", event);
    assert_eq!(
        scene
            .adapter
            .retire_predecessor_original(&creation, &reborn),
        PredecessorRetireOutcome::Orphaned,
    );
    assert!(
        !scene
            .adapter
            .release_orphaned_predecessor_original(&creation, &reborn),
    );
}

/// Healthy twin of the delayed-END split: when no open entry exists
/// at all (a taint, void or disposal already released it, or it
/// converted), retirement still reports `NothingRetained` and the
/// release refuses — the delayed-END `Orphaned` arm must not swallow
/// genuine absence. Kills the unconditional-orphan (N6) mutant.
#[test]
fn object_journal_predecessor_retire_without_open_entry_reports_nothing_retained() {
    let (mut scene, used, _, fence) = quarantine_end_stream_scene(true);
    assert!(scene.adapter.predecessor_claimed(&used));
    let create = function_id("C_CreateObject");
    let (native, event) = scene
        .adapter
        .staged.open
        .iter()
        .find(|(_, entry)| entry.begin_ordinal > fence && entry.function == create)
        .map(|(native, entry)| {
            (
                *native,
                entry
                    .end
                    .expect("post-void staged call")
                    .end
                    .payload_base()
                    .event,
            )
        })
        .expect("post-void staged call");
    let creation = scene.fixture.admit_original_event("C_CreateObject", event);
    scene.adapter.staged.take_open(native).expect("open entry taken");
    assert_eq!(
        scene.adapter.retire_predecessor_original(&creation, &used),
        PredecessorRetireOutcome::NothingRetained,
        "no open entry at all is genuine absence, not an orphan"
    );
    assert!(
        !scene
            .adapter
            .release_orphaned_predecessor_original(&creation, &used),
        "nothing retained means nothing to release"
    );
}

/// Quarantine-end keeps stream order, reversed-order twins. A use
/// that executed before the new proof binds the dead predecessor
/// (incarnation 0) and the successor never attributes it (`Sibling`:
/// solely dead-claimed), as the older destroy-then-recreate rule
/// pins; a later proof never back-dates an earlier call. The same
/// use after the proof binds the live successor and is its own.
#[test]
fn object_journal_quarantine_end_claims_follow_stream_order() {
    assert_eq!(
        quarantine_end_stream_order(true),
        (CallAttribution::Sibling, (0, 1), 1),
        "a use before the proof stays on the dead predecessor"
    );
    assert_eq!(
        quarantine_end_stream_order(false),
        (CallAttribution::Mine, (1, 1), 1),
        "a use after the proof binds the successor"
    );
}

#[test]
fn object_journal_quarantine_end_sign_never_mints_without_new_proof() {
    // The honest-unknown shape: a capable doom plus a void, then
    // steady Signs only. Every bind returns the same dead key,
    // seals keep refusing, nothing mints, nothing lifts.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    for sequence in 3..6 {
        let sign = begin_bytes(1, sequence, function_id("C_Sign"), 0);
        scene.ingest(&sign);
        let again = scene.attest_function("C_Sign");
        assert_eq!(
            again.key, proof.key,
            "steady Signs rebind the dead key, never a mint"
        );
    }
    assert_eq!(scene.adapter.domains.keys.len(), 1, "no mint without new proof");
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        0,
        "uses never end a quarantine"
    );
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

#[test]
fn object_journal_quarantine_end_destroy_alone_never_mints() {
    // Destroy proves nothing: a post-fence destroy alone never
    // mints, while the follow-up creation does. Destroyed objects
    // stay destroyed; only re-created ones re-prove.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.stream.consumed_through;
    let destroy = function_id("C_DestroyObject");
    let mut gone = begin_bytes(1, 3, destroy, 0);
    put_u64(&mut gone, 88, 0x9090_9090_9090_9090);
    gone[126] = 1;
    scene.ingest(&gone);
    scene.ingest(&end_bytes(&gone, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 70));
    let (_, destroy_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged destroy");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_DestroyObject", destroy_event);
    let bound = scene
        .adapter
        .attest_key(&admitted)
        .expect("a destroy binds its key");
    assert_eq!(
        bound.key, proof.key,
        "a destroy alone never mints, even with staged proof"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        0,
        "destroys never end a quarantine"
    );
    let second = begin_bytes(1, 4, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence && entry.function == create)
            .expect("post-void staged creation");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("the re-creation mints");
    assert_ne!(reborn.key, proof.key, "re-created objects re-prove");
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
}

#[test]
fn object_journal_quarantine_end_requires_void_fence() {
    // No void, no quarantine-end: a permanent taint with nothing
    // fenced stays stuck even for establishing calls.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let ghost = begin_bytes(9, 9, create, 0);
    assert_eq!(
        scene.ingest(&end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90)),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the contradiction taints the image"
    );
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::Refused,
        "nothing stages without a void fence"
    );
    let admitted = scene.fixture.admit_function("C_CreateObject");
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "no void, no mint"
    );
    assert_eq!(scene.adapter.domains.keys.len(), 1);
    let stale = scene
        .seal(&bootstrap)
        .expect_err("the tainted proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::ImageTainted);
}

#[test]
fn object_journal_quarantine_end_live_sibling_blocks_mint() {
    // Uniform sibling rule: a capable-doomed binding beside a live
    // unfenced registered sibling refuses its establishing mint
    // as ImageSealed, so the fresh incarnation never coexists
    // with a sibling still sealing sole-key history.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.stream.consumed_through;
    // A sibling binds past the fenced key and seals: live,
    // registered, unfenced.
    let staged = begin_bytes(2, 1, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let mut other = AttestationFixture::new(image_default());
    let (sibling_cut, sibling_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged sibling entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = other.admit_original_event("C_CreateObject", sibling_event);
    let sibling = scene
        .adapter
        .attest_key(&admitted)
        .expect("a sibling binds past a void-fenced sibling");
    assert_ne!(sibling.key, proof.key);
    scene
        .paired_admissions
        .insert(sibling_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        sibling,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let born = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    scene.seal_at(&born, 8).expect("the sibling seals");
    // The fenced key rebirths, then dooms capable at seal time.
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.attest();
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene
        .seal_at(&rebirth, 8)
        .expect("same-key rebirth seals past the void");
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 3, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 3, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene
        .seal_at(&rebirth, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    // New proof for the doomed binding refuses: the live
    // unfenced sibling holds the image. The newest staged
    // creation pairs (older staged creations belong to earlier
    // seals).
    let third = begin_bytes(1, 4, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let newest = scene
        .adapter
        .staged.open
        .values()
        .filter(|entry| entry.begin_ordinal > fence && entry.function == create)
        .map(|entry| {
            (
                entry.begin_ordinal,
                entry.end.expect("staged END").end.payload_base().event,
            )
        })
        .max_by_key(|(cut, _)| *cut)
        .expect("newest staged creation");
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", newest.1);
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageSealed),
        "a live unfenced sibling blocks the quarantine mint"
    );
    assert!(
        !scene.adapter.domains.keys.keys().any(|key| {
            key.incarnation > 0 && key.caller == proof.key.caller && key.router == proof.key.router
        }),
        "no incarnation mints beside a live sibling"
    );
}
