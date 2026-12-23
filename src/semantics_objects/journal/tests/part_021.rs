
#[test]
fn object_journal_fenced_taint_evidence_lifts_for_fresh_birth() {
    // Joint re-entry (taint quarantine): history re-presented
    // after a void contradicts the voided window (the floors still
    // hold the wiped sequences), which taints the image through
    // the production contradiction path. The taint evidence sits
    // inside the fenced window, so a fresh birth at the fence
    // lifts the quarantine and tracks; a taint rooted past the
    // fence still refuses.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let staged = begin_bytes(1, 2, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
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
    assert_eq!(
        scene.ingest(&staged),
        JournalDisposition::Contradiction(JournalContradiction::SequenceRegression),
        "re-presented voided history contradicts the retained floors"
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "the contradiction taints the image"
    );
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fenced taint lifts");
    scene.attest();
    let fresh = begin_bytes(1, 3, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    scene
        .seal_at(&rebirth, 8)
        .expect("fresh history seals past the lifted taint");
    // A taint rooted past the fence never lifts: the same scene
    // duplicates a fresh invocation and the next birth refuses.
    let genuine = begin_bytes(1, 9, create, 0);
    scene.ingest(&genuine);
    assert_eq!(
        scene.ingest(&genuine),
        JournalDisposition::Contradiction(JournalContradiction::DuplicateBegin),
        "a fresh duplicate is genuine evidence"
    );
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        scene.adapter.stream.consumed_through,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &grant),
        Err(BirthRefusal::ImageTainted),
        "fresh taint evidence keeps refusing"
    );
}

#[test]
fn object_journal_void_fenced_dead_binding_mints_fresh_incarnation() {
    // Joint re-entry (incarnation): a void dooms the tracked key
    // (a staged abandonment with corroborated negative evidence).
    // The doom stands: the old proof keeps refusing and its model
    // domain stays retired. The same binding (the continuing
    // process) mints a fresh incarnation key instead, which births
    // at the fence and tracks new sessions in its own domain.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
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
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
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
    let reborn = scene.attest_function("C_CreateObject");
    assert_ne!(
        reborn.key, proof.key,
        "re-entry mints a fresh incarnation, never the doomed key"
    );
    assert_ne!(
        reborn.domain(),
        proof.domain(),
        "the incarnation tracks its own model domain"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks new sessions past the void");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

/// A sole key that sealed once, then a seal-time doom grounded in a
/// dead frame with no void anywhere: the live shape where a
/// proof-destroying fallback close found no fence to mint past.
/// Returns the doomed proof and its bootstrap.
fn fallback_fence_doomed_scene() -> (Scene, JournalDomainProof, BootstrapReceipt) {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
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
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene.seal(&bootstrap).expect_err("seal-time doom");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(scene.adapter.domains.keys[&proof.key].refused);
    assert_eq!(*scene.adapter.stream.voided_through, 0, "no void in this run");
    (scene, proof, bootstrap)
}

#[test]
fn object_journal_fallback_close_mints_fenced_successor() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let (mut scene, proof, bootstrap) = fallback_fence_doomed_scene();
    // Control: without the close's fence the dead binding stays
    // doomed (the live refusal storm: no void ever fences it).
    let stuck = scene.attest_function("C_CreateObject");
    assert_eq!(stuck.key, proof.key, "an unfenced death mints nothing");
    let fence = scene.adapter.stream.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("the close fences the doomed key");
    assert_eq!(
        decision,
        FallbackFenceDecision {
            fence,
            chain: 0,
            backoff_passes: 0,
            successor_allowed: true,
            straddlers: 0,
            straddlers_at_least: false,
        }
    );
    assert_eq!(
        decision.gap_reason(3),
        format!(
            "install_segment_fallback_fenced calls=3 fence={fence} chain=0 backoff_passes=0 successor=minted straddlers=0"
        )
    );
    assert_eq!(
        scene.adapter.fence_destroyed_proof(&proof, fence + 5),
        None,
        "one decision per closed key"
    );
    let reborn = scene.attest_function("C_CreateObject");
    assert_eq!(
        reborn.key,
        JournalDomainKey {
            incarnation: proof.key.incarnation + 1,
            ..proof.key
        },
        "the close mints the next incarnation"
    );
    assert_ne!(reborn.domain(), proof.domain(), "fresh model domain");
    let below = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    assert_eq!(
        BootstrapReceipt::attest(&scene.adapter, &below),
        Err(BirthRefusal::BelowVoidFence),
        "no successor birth certifies history below the close"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("at-fence birth");
    let create = function_id("C_CreateObject");
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let success = scene
        .seal(&rebirth)
        .expect("the successor seals fresh post-fence proof");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), reborn.domain());
    let stale = scene.seal(&bootstrap).expect_err("old proof refuses");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

/// How the call that refuses the successor's birth sits against
/// the predecessor's fallback fence (each variant names its place
/// relative to that fence).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StraddleShape {
    /// BEGIN is the last ordinal at the fence, END after it.
    BeginAt,
    /// BEGIN strictly below the fence (later rows follow it), END
    /// after the fence.
    BeginBelow,
    /// BEGIN and END both at or below the fence: not a straddler.
    EndedBefore,
    /// BEGIN and an ABANDON both at or below the fence: the call
    /// ended there without a return, so it is not a straddler.
    AbandonedBefore,
    /// BEGIN and a corroborated ordinary return both at or below
    /// the fence (no END): proven returned, not a straddler.
    ReturnedBefore,
    /// BEGIN at the fence, its corroborated ordinary return after
    /// it (no END): a straddler.
    ReturnedAfter,
    /// BEGIN above the fence, at or below the successor's birth
    /// cut: a plain birth mismatch, not a straddler.
    BeginAbove,
    /// Two calls BEGIN at or below the fence and END after it: the
    /// seal pays for and counts the first, and stops with the
    /// second unvisited, so the count is a lower bound.
    TwoStraddlers,
    /// A straddler in the open table, then a second call refused
    /// for open capacity (a retained refused BEGIN) before the
    /// fence: the open scan decides on the straddler with the
    /// refused row unvisited, so the count is a lower bound.
    OpenThenRefused,
    /// Both calls refused for open capacity before the fence: the
    /// refused scan decides on the first with the second
    /// unvisited (no open straddler counted, a lower bound).
    TwoRefused,
    /// One capacity-refused BEGIN before the fence, its
    /// corroborated return after it: an exact straddler.
    RefusedReturnedAfter,
    /// One capacity-refused BEGIN and its corroborated return both
    /// before the fence: exactly no straddler.
    RefusedReturnedBefore,
    /// One capacity-refused BEGIN before the fence with no return
    /// seen: unknown, so zero is only a lower bound.
    RefusedUnreturned,
    /// A refused BEGIN returned after the fence (an exact
    /// straddler), then a second refused BEGIN left unvisited:
    /// the refused phase's own tail makes the count a lower bound.
    RefusedReturnedThenRefused,
    /// A capacity-refused BEGIN strictly above the fence (at the
    /// successor's birth cut), its return after the cut: a plain
    /// mismatch, never a straddler of that fence.
    RefusedAbove,
}

/// Run one straddle shape: returns the seal's gap, the successor's
/// recorded straddler mark, its sealed frontier and the successor
/// close's decision.
fn fallback_fence_straddle(
    shape: StraddleShape,
    reseed_before_close: bool,
) -> (
    Option<JournalGap>,
    Option<u64>,
    u64,
    FallbackFenceDecision,
    u64,
) {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A failed create: its ordinary return corroborates the call
    // without any object effect (an affecting return on the dead
    // key's image would taint it instead).
    const FAILED: u64 = pkcs11_types::CkRv::ARGUMENTS_BAD.0;
    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    let create = function_id("C_CreateObject");
    let call = begin_bytes(1, 3, create, 0);
    let begin_at = scene.adapter.stream.consumed_through + 1;
    let refused_single = matches!(
        shape,
        StraddleShape::RefusedReturnedAfter
            | StraddleShape::RefusedReturnedBefore
            | StraddleShape::RefusedUnreturned
            | StraddleShape::RefusedReturnedThenRefused
    );
    if shape == StraddleShape::TwoRefused || refused_single {
        scene.adapter.limits.open_calls = scene.adapter.staged.open.len();
    }
    if !matches!(
        shape,
        StraddleShape::BeginAbove | StraddleShape::RefusedAbove
    ) {
        scene.ingest(&call);
        assert_eq!(scene.adapter.stream.consumed_through, begin_at);
    }
    if shape == StraddleShape::OpenThenRefused {
        scene.adapter.limits.open_calls = scene.adapter.staged.open.len();
    }
    let second = begin_bytes(1, 4, create, 0);
    if matches!(
        shape,
        StraddleShape::TwoStraddlers | StraddleShape::OpenThenRefused | StraddleShape::TwoRefused
    ) {
        scene.ingest(&second);
    }
    if matches!(
        shape,
        StraddleShape::OpenThenRefused | StraddleShape::TwoRefused
    ) {
        let refused = usize::from(shape == StraddleShape::TwoRefused) + 1;
        assert_eq!(
            scene.adapter.staged.refused.len(),
            refused,
            "{shape:?}: control: the capacity refusals are retained"
        );
    }
    if shape == StraddleShape::EndedBefore {
        scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    }
    if shape == StraddleShape::RefusedReturnedThenRefused {
        scene.ingest(&second);
    }
    if refused_single {
        let refused = 1 + usize::from(shape == StraddleShape::RefusedReturnedThenRefused);
        assert_eq!(
            scene.adapter.staged.refused.len(),
            refused,
            "{shape:?}: control: refused"
        );
    }
    if shape == StraddleShape::RefusedReturnedBefore {
        scene.ingest_ordinary(ordinary_for(&call, FAILED));
        assert!(
            scene.adapter.staged.refused[0].corroborated_return.is_some(),
            "control: the refused row's return is corroborated"
        );
    }
    if shape == StraddleShape::ReturnedBefore {
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&call, FAILED)),
            JournalDisposition::ReturnObserved
        );
    }
    if shape == StraddleShape::AbandonedBefore {
        use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
        scene.ingest(&abandon_bytes(
            1,
            3,
            JOURNAL_REASON_EXEC_EXIT,
            (COOKIE, EXEC),
        ));
    }
    if shape == StraddleShape::BeginBelow {
        // Unrelated rows land after the BEGIN, before the close.
        let other = begin_bytes(2, 9, function_id("C_GetAttributeValue"), 0);
        scene.ingest(&other);
        assert!(scene.adapter.stream.consumed_through > begin_at);
    }
    let fence = scene.adapter.stream.consumed_through;
    scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("the close fences the doomed key");
    let reborn = scene.attest_function("C_CreateObject");
    assert_eq!(reborn.key.incarnation, proof.key.incarnation + 1);
    let mut birth_cut = fence;
    if matches!(
        shape,
        StraddleShape::RefusedReturnedAfter | StraddleShape::RefusedReturnedThenRefused
    ) {
        scene.ingest_ordinary(ordinary_for(&call, FAILED));
        assert!(
            scene.adapter.staged.refused[0]
                .corroborated_return
                .is_some_and(|at| at > fence),
            "control: the refused row's return lands after the fence"
        );
    }
    if shape == StraddleShape::ReturnedAfter {
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&call, FAILED)),
            JournalDisposition::ReturnObserved
        );
        assert!(scene.adapter.stream.consumed_through > fence);
    }
    if shape == StraddleShape::BeginAbove {
        scene.ingest(&call);
        birth_cut = scene.adapter.stream.consumed_through;
    }
    if shape == StraddleShape::RefusedAbove {
        scene.adapter.limits.open_calls = scene.adapter.staged.open.len();
        assert_eq!(
            scene.ingest(&call),
            JournalDisposition::BeginRefusedCapacity,
            "control: the above-fence call is a capacity refusal"
        );
        birth_cut = scene.adapter.stream.consumed_through;
        assert!(
            birth_cut > fence,
            "control: the refused BEGIN is above the fence"
        );
        scene.ingest_ordinary(ordinary_for(&call, FAILED));
        assert!(
            scene.adapter.staged.refused[0]
                .corroborated_return
                .is_some_and(|at| at > birth_cut),
            "control: its return lands past the cut"
        );
    }
    // The returned shapes carry no END: the corroborated ordinary
    // return is their only terminal evidence.
    if !matches!(
        shape,
        StraddleShape::EndedBefore
            | StraddleShape::AbandonedBefore
            | StraddleShape::ReturnedBefore
            | StraddleShape::ReturnedAfter
            | StraddleShape::TwoRefused
            | StraddleShape::RefusedReturnedAfter
            | StraddleShape::RefusedReturnedBefore
            | StraddleShape::RefusedUnreturned
            | StraddleShape::RefusedReturnedThenRefused
            | StraddleShape::RefusedAbove
    ) {
        scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    }
    // A capacity-refused BEGIN keeps no open row, so it stays
    // retained without an END here (still in flight at the seal).
    if shape == StraddleShape::TwoStraddlers {
        scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 71));
    }
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        birth_cut,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant)
        .unwrap_or_else(|refusal| panic!("{shape:?}: at-fence birth {refusal:?}"));
    let gap = scene.seal(&rebirth).err().map(|failure| failure.gap);
    let straddler = scene
        .adapter
        .domains.death_marks
        .get(&reborn.key)
        .and_then(|marks| marks.straddler);
    let sealed = scene.adapter.domains.keys[&reborn.key].sealed_through;
    if reseed_before_close {
        // A new episode: the reseed of the refused birth's image.
        scene.adapter.clear_bootstraps_for_reseed(COOKIE, EXEC);
    }
    let close_at = scene.adapter.stream.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&reborn, close_at)
        .expect("the successor's own close fences it");
    (gap, straddler, sealed, decision, begin_at)
}

/// The refused-phase twin of the unfenced cell: two capacity-refused
/// BEGINs on an incarnation-0 key (no inherited fence) and an
/// attach-observed birth. The refused scan decides on the first with
/// the second unread, yet with no fence there is no straddler and no
/// lower bound.
#[test]
fn object_journal_unfenced_refused_tail_flags_no_bound() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_CreateObject");
    assert_eq!(proof.key.incarnation, 0, "control: no predecessor");
    let create = function_id("C_CreateObject");
    scene.adapter.limits.open_calls = scene.adapter.staged.open.len();
    for sequence in [3, 4] {
        assert_eq!(
            scene.ingest(&begin_bytes(1, sequence, create, 0)),
            JournalDisposition::BeginRefusedCapacity
        );
    }
    assert_eq!(scene.adapter.staged.refused.len(), 2, "control: two refused rows");
    let birth = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        scene.adapter.stream.consumed_through,
        scene.closure_generation(),
    );
    let visits_before = scene.adapter.barrier_row_visits_for_test();
    let gap = scene.seal(&birth).err().map(|failure| failure.gap);
    let visits = scene.adapter.barrier_row_visits_for_test() - visits_before;
    let marks = scene
        .adapter
        .domains.death_marks
        .get(&proof.key)
        .map(|marks| (marks.straddler, marks.straddlers_unscanned));
    // No entry at all: the mismatch arm records death marks only
    // for a straddler or an unscanned remainder, so absence is the
    // no-bound verdict. The visit count below proves the scan ran.
    assert!(
        marks.is_none(),
        "an unfenced refused tail records no death-marks entry: neither a straddler nor a bound"
    );
    assert_eq!(
        visits, 1,
        "the paid scan visits exactly the deciding row; the second refusal stays unread"
    );
    assert_eq!(
        (gap, marks.unwrap_or((None, false))),
        (Some(JournalGap::BootstrapMismatch), (None, false)),
        "an unfenced refused tail records neither a straddler nor a bound"
    );
}

/// A plain birth mismatch on a key with no inherited fallback
/// fence (incarnation 0) is never a straddler, so rows left
/// unvisited past it raise no lower-bound flag: only a fence the
/// key inherited can make an unvisited row a possible straddler.
#[test]
fn object_journal_unfenced_mismatch_flags_no_straddler_bound() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_CreateObject");
    assert_eq!(proof.key.incarnation, 0, "control: no predecessor");
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 3, create, 0);
    let second = begin_bytes(1, 4, create, 0);
    scene.ingest(&first);
    scene.ingest(&second);
    let birth_cut = scene.adapter.stream.consumed_through;
    // An unrelated later row on another thread: whichever row
    // decides, an open row stays unvisited past it.
    scene.ingest(&begin_bytes(2, 9, function_id("C_GetAttributeValue"), 0));
    // Every call stays open at the seal.
    assert_eq!(scene.adapter.staged.open.len(), 3, "control: three open rows");
    // An attach-observed birth decides through the seal scan (an
    // exec-marker birth refuses before it).
    let birth = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        birth_cut,
        scene.closure_generation(),
    );
    let gap = scene.seal(&birth).err().map(|failure| failure.gap);
    let marks = scene
        .adapter
        .domains.death_marks
        .get(&proof.key)
        .map(|marks| (marks.straddler, marks.straddlers_unscanned));
    assert_eq!(
        (gap, marks.unwrap_or((None, false))),
        (Some(JournalGap::BootstrapMismatch), (None, false)),
        "an unfenced mismatch records neither a straddler nor a bound"
    );
}

/// A call that begins at or below the fallback fence and returns
/// after it refuses the successor's birth (`BootstrapMismatch`),
/// converts nothing, and is counted as a straddler in the
/// successor's own close decision, apart from its replayed calls.
/// A call ended before the fence, or begun above it, is a plain
/// mismatch with no straddler count.
#[test]
fn object_journal_fallback_fence_straddler_is_never_attributed() {
    let rows = [
        StraddleShape::BeginAt,
        StraddleShape::BeginBelow,
        StraddleShape::EndedBefore,
        StraddleShape::AbandonedBefore,
        StraddleShape::ReturnedBefore,
        StraddleShape::ReturnedAfter,
        StraddleShape::BeginAbove,
        StraddleShape::TwoStraddlers,
    ]
    .map(|shape| {
        let (gap, straddler, sealed, decision, begin_at) = fallback_fence_straddle(shape, false);
        (
            shape,
            gap,
            straddler.map(|begin| begin == begin_at),
            sealed,
            (decision.straddlers, decision.straddlers_at_least),
            decision.chain,
            decision.gap_reason(1).ends_with(&format!(
                " straddlers{}{}",
                if decision.straddlers_at_least {
                    ">="
                } else {
                    "="
                },
                decision.straddlers
            )),
        )
    });
    use StraddleShape::*;
    let mismatch = Some(JournalGap::BootstrapMismatch);
    assert_eq!(
        rows,
        [
            (BeginAt, mismatch, Some(true), 0, (1, false), 1, true),
            (BeginBelow, mismatch, Some(true), 0, (1, true), 1, true),
            (EndedBefore, mismatch, None, 0, (0, false), 1, true),
            (AbandonedBefore, mismatch, None, 0, (0, false), 1, true),
            (ReturnedBefore, mismatch, None, 0, (0, false), 1, true),
            (ReturnedAfter, mismatch, Some(true), 0, (1, false), 1, true),
            (BeginAbove, mismatch, None, 0, (0, false), 1, true),
            (TwoStraddlers, mismatch, Some(true), 0, (1, true), 1, true),
        ],
        "straddlers refuse, convert nothing and are counted only when they cross the fence"
    );
}

/// Rows the refusing scan left unvisited may be capacity-refused
/// BEGINs as well as open rows: either kind makes the count a lower
/// bound, in the open phase (a refused row after the deciding
/// straddler) and in the refused phase (a refused row after the
/// deciding refused one).
#[test]
fn object_journal_refused_rows_past_the_decision_bound_the_count() {
    let rows = [
        StraddleShape::OpenThenRefused,
        StraddleShape::TwoRefused,
        StraddleShape::RefusedReturnedAfter,
        StraddleShape::RefusedReturnedBefore,
        StraddleShape::RefusedUnreturned,
        StraddleShape::RefusedReturnedThenRefused,
        StraddleShape::RefusedAbove,
    ]
    .map(|shape| {
        let (gap, straddler, _, decision, begin_at) = fallback_fence_straddle(shape, false);
        (
            shape,
            gap,
            straddler.map(|begin| begin == begin_at),
            (decision.straddlers, decision.straddlers_at_least),
        )
    });
    use StraddleShape::*;
    let mismatch = Some(JournalGap::BootstrapMismatch);
    assert_eq!(
        rows,
        [
            (OpenThenRefused, mismatch, Some(true), (1, true)),
            (TwoRefused, mismatch, None, (0, true)),
            (RefusedReturnedAfter, mismatch, Some(true), (1, false)),
            (RefusedReturnedBefore, mismatch, None, (0, false)),
            (RefusedUnreturned, mismatch, None, (0, true)),
            (RefusedReturnedThenRefused, mismatch, Some(true), (1, true)),
            (RefusedAbove, mismatch, None, (0, false)),
        ],
        "an unvisited refused row past the decision is a possible straddler"
    );
}

/// B4 (round 13): a straddler tallied by a refused birth belongs to
/// that episode. A reseed of the image starts a new one, so the
/// key's later close reports no straddler; the same close without
/// the reseed still reports it (control).
#[test]
fn object_journal_reseed_clears_the_straddler_tally() {
    let rows = [false, true].map(|reseed| {
        let (gap, straddler, _, decision, begin_at) =
            fallback_fence_straddle(StraddleShape::TwoStraddlers, reseed);
        (
            reseed,
            gap,
            straddler == Some(begin_at),
            decision.straddlers,
            decision.straddlers_at_least,
        )
    });
    let mismatch = Some(JournalGap::BootstrapMismatch);
    assert_eq!(
        rows,
        [
            (false, mismatch, true, 1, true),
            (true, mismatch, true, 0, false),
        ],
        "only the episode that refused reports its straddlers"
    );
}

/// Doom a minted successor on its first seal (no validated birth):
/// birth at `fence`, then an exit-grounded abandonment with
/// corroborated negative evidence refuses the key.
fn doom_unsealed_successor(
    scene: &mut Scene,
    successor: JournalDomainProof,
    fence: u64,
    thread: u64,
) {
    let grant = SessionBirthGrant::scripted(
        successor,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let receipt = BootstrapReceipt::attest(&scene.adapter, &grant).expect("successor birth");
    doom_sealed_key(scene, &receipt, thread);
    assert_eq!(
        scene.adapter.domains.keys[&successor.key].sealed_through, 0,
        "the successor never validated a birth"
    );
}

/// Doom one key at its next seal: an exit-grounded abandonment
/// with corroborated negative evidence (dead-frame grounding).
fn doom_sealed_key(scene: &mut Scene, receipt: &BootstrapReceipt, thread: u64) {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use pkcs11_types::CkRv;

    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(thread, 1, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(thread, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene.seal(receipt).expect_err("seal-time doom");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(scene.adapter.domains.keys[&receipt.proof().key].refused);
}
