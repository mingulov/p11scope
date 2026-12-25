
#[test]
fn review_duplicate_terminal_after_derived_promotes() {
    // JK-19b F1 pin: derived absence is consumed on arrival. A
    // second terminal for one refused key is genuinely
    // duplicative and promotes the shed-taint to permanent.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a duplicate terminal after a derived one promotes"
    );
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review_derived_absence_is_image_scoped() {
    // JK-19b F1 pin: derived absence never crosses images. A
    // refused key of the shed image does not excuse another
    // image's unmatched terminal for the same native key.
    let mut scene = Scene::new(image_default());
    let other = (COOKIE + 11, EXEC);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    let foreign_begin = begin_bytes_image(1, 1, create, 0, other);
    let foreign_end = end_bytes(&foreign_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&foreign_end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused(other),
        "another image's unmatched terminal still taints"
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "the shed image itself still lifts"
    );
    scene.adapter.untaint_shed_image(other);
    assert!(
        scene.adapter.image_refused(other),
        "the contradiction-tainted image never lifts"
    );
}

#[test]
fn object_journal_void_wiped_begin_end_stays_untainted() {
    // A neutral BEGIN wiped by a void leaves its terminal
    // expected-absent: the straddling END keeps the Contradiction
    // disposition and telemetry, but it is the void working as
    // intended, not new evidence, so it never permanently taints
    // the image. Only effect-neutral calls are excused (a
    // state-changing call that outlived its wipe is unattributed
    // state change); C_SignInit reads a binding without changing
    // later resolution.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped terminal must not taint"
    );
}

#[test]
fn object_journal_void_wiped_begin_abandon_stays_untainted() {
    // Abandon twin of the void-wipe twin above: a neutral BEGIN
    // wiped by a void leaves its ABANDON expected-absent too,
    // never a permanent taint.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, sign, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped abandon must not taint"
    );
}

#[test]
fn object_journal_void_staged_end_duplicate_still_taints() {
    // A call whose END was already staged before the void has no
    // terminal still to arrive: the void must not record it
    // expected-absent, so re-ingesting the same END after the void
    // still promotes the image (duplicates still promote, also on
    // the void path).
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    scene.adapter.void_staged();
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a duplicate terminal after a void still promotes"
    );
}

#[test]
fn object_journal_lifted_image_destroy_end_still_taints() {
    // A destroy dropped by a shed-taint must not ride the lift:
    // the lift clears the taint but purges non-neutral absences,
    // so the straddling END still taints instead of disappearing
    // a state change from the object model.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted-image destroy terminal still taints"
    );
}

#[test]
fn void_wiped_destroy_end_disposes_without_taint() {
    // A void-wiped state-changing terminal is expected fallout of
    // fenced known loss, not new contradiction evidence: the void
    // already disclosed the loss, so the straddling END disposes
    // (never proves) with telemetry instead of tainting the image.
    // The disposed call stays unproven; only the image-wide taint
    // goes, so later births still succeed.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped destroy terminal must not taint"
    );
    assert_eq!(
        scene
            .adapter
            .contradiction_diagnosis()
            .terminal_before_begin,
        1,
        "the disposal still counts telemetry"
    );
}

#[test]
fn void_wiped_destroy_abandon_disposes_without_taint() {
    // ABANDON half of the void-wipe destroy twin above: the void
    // records every wiped BEGIN expected-absent regardless of
    // function, so the straddling abandon disposes without taint.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped destroy abandon must not taint"
    );
    assert_eq!(
        scene
            .adapter
            .contradiction_diagnosis()
            .terminal_before_begin,
        1,
        "the disposal still counts telemetry"
    );
}

#[test]
fn scoped_wipe_destroy_end_disposes_without_taint() {
    // Scoped twin of the void-wipe destroy twin: a watchdog scoped
    // void sheds its stuck session the same way, so a state-changing
    // terminal arriving for a scoped-wiped BEGIN disposes without
    // tainting the image either.
    use super::joint_driver::JointVoidScope;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut harness = OwnerHarness::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let proof = harness.attest();
    harness.ingest(&begin);
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        harness.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !harness.owner.adapter().image_refused((COOKIE, EXEC)),
        "a scoped-wiped destroy terminal must not taint"
    );
}

#[test]
fn void_wiped_bad_return_end_disposes_without_taint() {
    // Return-axis twin of the void-wipe destroy disposal: a void-wiped
    // neutral call whose END reports a handle/session failure is the
    // same expected fallout (the void's fence and named gap already
    // disclose the loss), so it disposes with telemetry instead of
    // tainting. Mirrors the old bad-return pin's rig (C_SignInit +
    // OBJECT_HANDLE_INVALID) with the disposal contract.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let rv = pkcs11_types::CkRv::OBJECT_HANDLE_INVALID.0;
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, rv, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped bad-return terminal must not taint"
    );
    assert_eq!(
        scene
            .adapter
            .contradiction_diagnosis()
            .terminal_before_begin,
        1,
        "the disposal still counts telemetry"
    );
}

#[test]
fn void_wiped_destroy_end_then_handle_reuse_rebinds_new_object() {
    // Post-disposal binding proof: a successful destroy straddling a
    // fenced void disposes (never proves), and a later create reusing
    // the same session+handle rebinds a NEW object instead of naming
    // the destroyed key. The safety is model-side, not claim-side:
    // the void retires the domain's live views, clears its bindings
    // and bumps its generation (fence_void -> outcome_lost(Voided) ->
    // void_bootstrap), so the reconversion above the fence mints
    // fresh. Same-key reconversion is the strongest case (shared
    // namespace); rebirth adds key separation on top.
    use crate::semantics_objects::{Lifetime, ObjectGap};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let destroy = function_id("C_DestroyObject");
    // Live object O1 minted on the CREATE result handle.
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let first = scene.seal(&bootstrap).expect("sole key seals");
    let destroyed = first
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            ObjectEffect::Created { object, .. } => Some(*object),
            _ => None,
        })
        .expect("the create effect names O1");
    {
        let before = scene.model.project();
        assert_eq!(
            before.object(destroyed).expect("O1 projects").lifetime,
            Lifetime::Live
        );
    }
    // A successful destroy straddles an H3-loss void: its BEGIN is
    // wiped and its END disposes without tainting. The kill names the
    // CREATE result handle the default END mints.
    let mut kill = begin_bytes(1, 2, destroy, 0);
    put_u64(&mut kill, 88, 0x9090_9090_9090_9090);
    kill[126] = 1;
    assert_eq!(scene.ingest(&kill), JournalDisposition::BeginAdmitted);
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
    let end = end_bytes(&kill, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 60);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped destroy terminal must not taint"
    );
    // The void retired O1 as lost; the disposed destroy proved
    // nothing, so O1 is never destroyed.
    {
        let lost = scene.model.project();
        assert_eq!(
            lost.object(destroyed)
                .expect("O1 survives the void")
                .lifetime,
            Lifetime::Retired(ObjectGap::OutcomeLost),
            "the void retires O1 as lost, never destroyed"
        );
    }
    // Reconversion reusing the same handle binds a new live object.
    scene.attest();
    let next = begin_bytes(1, 3, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let reconverted = scene.seal_at(&resume, 7).expect("post-void history seals");
    assert!(
        !reconverted
            .effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::Destroyed { .. })),
        "the disposed destroy proves no destruction"
    );
    let rebound = reconverted
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            ObjectEffect::Created { object, .. } => Some(*object),
            _ => None,
        })
        .expect("the reconversion creates");
    assert_ne!(rebound, destroyed, "the reused handle names a new object");
    {
        let after = scene.model.project();
        assert_eq!(
            after.object(rebound).expect("new view").lifetime,
            Lifetime::Live
        );
        assert_eq!(
            after.object(destroyed).expect("old view").lifetime,
            Lifetime::Retired(ObjectGap::OutcomeLost)
        );
    }
}

#[test]
fn object_journal_lifted_dropped_destroy_abandon_still_taints() {
    // ABANDON half of the lifted-image destroy twin: the taint drop
    // records every open regardless of function, so only the lift
    // purge keeps a dropped destroy from riding the lift — the
    // abandon arrival consumes blindly, with no END-style gate.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted dropped-destroy abandon still taints"
    );
}

#[test]
fn object_journal_lifted_refused_destroy_terminals_still_taint() {
    // A destroy BEGIN refused while tainted records its key
    // expected-absent, so only the lift purge removes it. The END
    // leg would still taint through the arrival gate alone; the
    // ABANDON leg (fresh scene, since the END leg taints its
    // image) is the purge pin — without the purge the abandon is
    // excused and the image stays clean.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let destroy = function_id("C_DestroyObject");
    let mut begin = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted refused-destroy END still taints"
    );
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "precondition: the shed-taint lifts"
    );
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a lifted refused-destroy abandon still taints"
    );
}

#[test]
fn object_journal_void_wiped_noend_begin_end_still_taints() {
    // A void wipe must not excuse what the live entry would reject:
    // a NO_END BEGIN wiped by a void is skipped like a staged
    // terminal, so its END still taints instead of being swallowed
    // as expected-absent.
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, JOURNAL_BEGIN_NO_END);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped NO_END terminal still taints"
    );
}

#[test]
fn object_journal_void_wiped_corroborated_begin_end_still_taints() {
    // A void wipe must not excuse what the live entry would reject:
    // an END for a corroborated return is a never-both
    // contradiction (CallAndEnd), so a corroborated BEGIN wiped by
    // a void is skipped and its END still taints.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign_init, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );
    scene.adapter.void_staged();
    let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a void-wiped corroborated terminal still taints"
    );
}

#[test]
fn object_journal_void_staged_abandon_duplicate_still_taints() {
    // Abandon half of the staged-terminal filter: a call whose
    // ABANDON was already staged before the void has no terminal
    // still to arrive, so the void must not record it
    // expected-absent and re-ingesting the same ABANDON after the
    // void still promotes. A neutral function isolates the
    // staged-terminal arm from the effect-neutral filter.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    let mut scene = Scene::new(image_default());
    let sign_init = function_id("C_SignInit");
    let begin = begin_bytes(1, 1, sign_init, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.adapter.void_staged();
    assert_eq!(
        scene.ingest(&abandon),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a duplicate abandon after a void still promotes"
    );
}

#[test]
fn review2_localized_raw_refusal_during_shed_grace_stays_refused() {
    // Round-2 F1: a localized raw refusal during shed grace is
    // independent invalidation evidence. It must revoke shed-only
    // lift eligibility even though the image is already
    // shed-tainted, so the later timely-bind lift keeps the
    // image refused.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    let failure = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::once((COOKIE, EXEC)),
        false,
        JournalGap::ImageTainted,
    );
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(
        !scene.adapter.stream.invalidated,
        "a localized refusal never voids globally"
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a localized raw refusal during shed grace makes the taint permanent"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review2_negative_only_during_shed_grace_stays_refused() {
    // Round-2 F2: a negative-only invocation during shed grace is
    // independent invalidation evidence. The tainted-BEGIN
    // shortcut must not skip it: the record still interprets as
    // the invalidation signal and the taint turns permanent.
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;

    // Untainted control: the same record shape is the genuine
    // valid NO_END signal.
    let mut control = Scene::new(image_default());
    let init = function_id("C_InitToken");
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        control.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );

    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        scene.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "negative-only evidence during shed grace makes the taint permanent"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review2_shed_after_negative_only_stays_refused() {
    // Round-2 F2 twin, other order: a negative-only invalidation
    // taints permanently first, so a later shed must not gain
    // lift eligibility.
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;

    let mut scene = Scene::new(image_default());
    let init = function_id("C_InitToken");
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        scene.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );
    assert!(scene.adapter.image_refused((COOKIE, EXEC)));
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        scene.adapter.image_refused((COOKIE, EXEC)),
        "a shed after a negative-only invalidation must not gain lift eligibility"
    );
    assert!(!scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn review2_tainted_begin_modeled_call_stays_liftable() {
    // Round-2 F2 guard pin: endpoint interpretation before the
    // tainted-BEGIN shortcut must not promote ordinary modeled
    // calls. Positive staging for a tainted image still refuses,
    // and the shed-taint still lifts.
    let mut scene = Scene::new(image_default());
    assert!(scene.adapter.refuse_other_caller_image((COOKIE, EXEC)));
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    scene.adapter.untaint_shed_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "a refused modeled BEGIN must not promote"
    );
    assert!(scene.adapter.shed_taint_lifted((COOKIE, EXEC)));
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("lifted image attests");
}

#[test]
fn object_journal_bounded_uppers_keep_max_only() {
    // I5: only the maximum bounded-loss upper is retained. Two
    // bounded losses across two seals must not grow a per-loss
    // vector; the fence needs the max alone.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(3);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal covers through 2");
    for sequence in [2u64, 3] {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&begin, 0)),
            JournalDisposition::ReturnObserved
        );
        assert_eq!(
            scene.ingest(&abandon_bytes(
                1,
                sequence,
                JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
                (COOKIE, EXEC)
            )),
            JournalDisposition::AbandonStaged
        );
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("bounded loss seals");
    }
    let state = scene.adapter.domains.keys.get(&proof.key).expect("sealed key");
    // Return cuts 4 then 7: the retained max is 7, never a vector.
    assert_eq!(state.bounded_upper, Some(7));
}

#[test]
fn object_journal_refused_begin_propagates_invalidation_effects() {
    // I4: a capacity refusal retires live views; those retirement
    // effects must reach the seal's effects, never a dropped local.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest_calls(2);
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    scene.attest_session_function(0x2222_2222_2222_2222, "C_CreateObject");
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creation seals");
    assert_eq!(scene.model.project().objects.len(), 1);
    // Fill the open table, then one capacity refusal with a
    // corroborating return. The open begins carry distinct session
    // words so the return witnesses only the refused begin.
    let mut second = begin_bytes(1, 2, create, 0);
    put_u64(&mut second, 80, 0x1111_1111_1111_1111);
    let mut third = begin_bytes(1, 3, create, 0);
    put_u64(&mut third, 80, 0x2222_2222_2222_2222);
    assert_eq!(scene.ingest(&second), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&third), JournalDisposition::BeginAdmitted);
    let fourth = begin_bytes(1, 4, create, 0);
    assert_eq!(
        scene.ingest(&fourth),
        JournalDisposition::BeginRefusedCapacity
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&fourth, 0)),
        JournalDisposition::ReturnObserved
    );
    // The frontier must cover the bound's authority before the seal
    // claims it.
    let mut pad = ordinary_for(&fourth, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal(&bootstrap)
        .expect("refusal seals with its bound");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Retired {
                reason: super::ObjectGap::PendingCapacity,
                ..
            }
        )),
        "retirement reaches seal effects: {:?}",
        success.effects.effects
    );
}

#[test]
fn object_journal_long_open_call_spans_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // One neutral call held open across fifty seals while fifty
    // creations complete: the watermark holds the span, every seal
    // lists the held call, and the late terminal settles it without
    // disturbing settled history. The held call is neutral (a slow
    // operation), since a held creation would genuinely collide with
    // everything inside its span.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(50);
    scene.attest_function("C_Sign");
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let held = begin_bytes(1, 1, sign, 0);
    scene.ingest(&held);
    let bootstrap = scene.bootstrap(proof, 0);
    let mut settled_total = 0;
    for sequence in 2..=51u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        scene.ingest(&begin);
        // Distinct result handles: fifty-one creates minting one
        // handle would be genuinely contradictory aliasing.
        let mut end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        put_u64(&mut end, 24 + 368 + 32, 0x9000_0000_0000_0000 + sequence);
        scene.ingest(&end);
        let sealed = scene.seal(&bootstrap).expect("span seal passes");
        // The open list is cumulative: every seal lists the held call
        // while newly settling exactly its own pair.
        assert_eq!(sealed.prefix.open_keys().len(), 1);
        settled_total += sealed.prefix.settled().len();
    }
    assert_eq!(settled_total, 51);
    // The watermark held everything: nothing applied yet.
    assert!(scene.model.project().objects.is_empty());
    scene.ingest(&end_bytes_absent(&held, 0, ENTRY_NS + 90));
    let closed = scene.seal(&bootstrap).expect("closing seal passes");
    assert!(closed.prefix.open_keys().is_empty());
    assert_eq!(scene.model.project().objects.len(), 50);
}

#[test]
fn a_refusal_right_after_a_void_covers_the_records_still_to_be_read() {
    // The refusal is decided before the records of its batch are read, so a
    // void that ended just before that batch says nothing about them.
    let mut scene = Scene::new(image_default());
    let tool = (COOKIE + 11, EXEC);
    let create = function_id("C_CreateObject");
    assert_eq!(
        scene.ingest(&begin_bytes(1, 1, create, 0)),
        JournalDisposition::BeginAdmitted
    );
    let _ = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    scene.adapter.stream.invalidated = false;
    assert!(scene.adapter.refuse_other_caller_image(tool));
    let begin = begin_bytes_image(2, 1, create, 0, tool);
    assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    scene.ingest(&end);
    assert!(scene.adapter.unbound_staging_images_for_test().is_empty());
    assert!(!scene.adapter.taint_lifts_at_fence_for_test(tool));

    // The next void covers those records, and with them the refusal.
    let _ = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert!(scene.adapter.taint_lifts_at_fence_for_test(tool));
}

#[test]
fn a_second_refusal_drops_the_records_admitted_since_the_fence_passed_the_first() {
    // The fence passed the first refusal, so a slow call was admitted. The
    // process loses another call before the slow one ends: nobody will ever
    // own that record, and every signer would wait behind it.
    for contradiction in [false, true] {
        let mut scene = Scene::new(image_default());
        let tool = (COOKIE + 11, EXEC);
        let create = function_id("C_CreateObject");
        assert!(scene.adapter.refuse_other_caller_image(tool));
        scene.ingest(&begin_bytes(1, 1, create, 0));
        let _ = scene
            .adapter
            .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
        scene.adapter.stream.invalidated = false;
        let begin = begin_bytes_image(2, 1, create, 0, tool);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        if contradiction {
            scene.adapter.taint_image_for_test(tool);
        } else {
            assert!(scene.adapter.refuse_other_caller_image(tool));
        }
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        scene.ingest(&end);
        let unowned = scene.adapter.unbound_staging_images_for_test();
        assert!(unowned.is_empty(), "{contradiction}: {unowned:?}");
    }
}
