
#[test]
fn object_journal_session_exec_birth_recheck_withdraws_after_latch_or_cap() {
    // M6: an accepted birth is withdrawn at the next take: the
    // production recheck path re-runs the observation against
    // current native rows, so a latch tripped (or the cap spent)
    // after the first take refuses the second. Every row below
    // is natively published; only the take count advances.
    use crate::attach::{BirthObservationRefusal, ExecBirthSource};
    use crate::semantics_objects::journal::BirthEvidenceSource;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (ready_row, control, _) =
        publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    let mut first = ExecBirthSource::over(
        NativeBirthRows {
            row: ready_row,
            control,
        },
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    first.take_birth_evidence(SealCut::scripted(0, 0)).expect("below-cap birth takes");
    // The latch trips natively after the take (an admit/exec
    // mismatch); the same process re-taken refuses.
    let (_, latched, latched_wins) = publisher.publish(&["0", "1", "0", "1"]);
    assert_eq!(latched_wins, 0, "mismatch admits nothing");
    assert_eq!(latched.failed, 1, "mismatch trips the latch natively");
    let mut retake = ExecBirthSource::over(
        NativeBirthRows {
            row: ready_row,
            control: latched,
        },
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    assert_eq!(
        retake.take_birth_evidence(SealCut::scripted(0, 0)),
        Err(BirthObservationRefusal::LatchTripped)
    );
    // Spending the cap natively after the take refuses the same way.
    let (_, spent, _) = publisher.publish(&["0", "16777216"]);
    let mut capped = ExecBirthSource::over(
        NativeBirthRows {
            row: ready_row,
            control: spent,
        },
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    assert_eq!(
        capped.take_birth_evidence(SealCut::scripted(0, 0)),
        Err(BirthObservationRefusal::SpentExhausted)
    );
}

#[test]
fn object_journal_session_absence_birth_seals_on_quiet_history() {
    // Same native-positive selector now exercises actual collected H0,
    // the earlier genuine absence/cut and one retained witness.
    crate::semantic_capture::assert_actual_absence_birth_fixture();
}

#[test]
fn object_journal_session_absence_birth_refuses_per_producer() {
    // C1: every absence producer gates observation with its own
    // finite refusal; nothing mints on any failure. Rows are
    // natively published; the negative and the appearance pass
    // the production protocols; the router is real.
    use crate::attach::{BirthObservationRefusal, observe_absence_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    // Marker: only the unmarked native word observes; a READY
    // publication or a DIRTY poisoning refuses.
    for args in [&["0", "1"][..], &["0", "0", "1"][..]] {
        let (row, control, _) = publisher.publish(args);
        let mut rows = NativeBirthRows { row, control };
        let mut router = scan_router(domain);
        assert_eq!(
            observe_absence_birth(
                &mut rows,
                absence_proof(
                    domain,
                    COOKIE,
                    SCAN_FILE,
                    0,
                    closure,
                    absence_entries_free(),
                    0
                ),
                scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
                &mut router,
                scene.fixture.binding(),
                scene.fixture.attachment(),
                &admitted,
            ),
            Err(BirthObservationRefusal::MarkerPublished),
            "publisher [{:?}]",
            args
        );
    }
    // Witness continuity: a negative of another process, or an
    // appearance of another process, domain, or file, is not this
    // birth's witness pair — whichever side drifts.
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    for (negative_cookie, appearance_cookie) in [(COOKIE + 1, COOKIE + 1), (COOKIE, COOKIE + 1)] {
        let mut rows = NativeBirthRows { row, control };
        let mut router = scan_router(domain);
        assert_eq!(
            observe_absence_birth(
                &mut rows,
                absence_proof(
                    domain,
                    negative_cookie,
                    SCAN_FILE,
                    0,
                    closure,
                    absence_entries_free(),
                    0
                ),
                scan_proof(domain, appearance_cookie, SCAN_FILE, 1, full.clone(), 0),
                &mut router,
                scene.fixture.binding(),
                scene.fixture.attachment(),
                &admitted,
            ),
            Err(BirthObservationRefusal::AppearanceForeign),
            "negative {negative_cookie} appearance {appearance_cookie}"
        );
    }
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE + 1, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceForeign)
    );
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(
                NativeDomainId::mint(),
                COOKIE,
                SCAN_FILE,
                1,
                full.clone(),
                0
            ),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceForeign)
    );
    // Generation: a negative that ran under another closure is
    // not this birth's witness.
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure.wrapping_add(1),
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::GenerationMismatch)
    );
    // Advancement: unchanged counters past the negative are a
    // re-presentation, not an appearance.
    let mut rows = NativeBirthRows { row, control };
    let mut router = scan_router(domain);
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 0, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceNotAdvanced)
    );
    // New appearance: epochs the router already holds are not an
    // appearance (birth once, then re-present the same pair).
    let mut router = scan_router(domain);
    let mut rows = NativeBirthRows { row, control };
    observe_absence_birth(
        &mut rows,
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            0,
        ),
        scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
        &mut router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("first presentation births");
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::AppearanceRejected)
    );
}

#[test]
fn object_journal_session_absence_witness_refuses_moved_mapping() {
    // C1a(b): the disjoint-replacement reading is dead. A scan
    // that CONTAINS the watched mapping — the mremap shape (the
    // same file-backed mapping moved to disjoint addresses) —
    // cannot witness absence: the negative seal refuses with
    // Present, so the absence gate is unfirable and the positive
    // stays withheld. Identity decides, never addresses.
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    let (domain, _, _, _) = admitted.journal_binding();
    assert!(matches!(
        crate::attach::image_query::acquire_test_absence(
            domain,
            ImageIdentity {
                task_cookie: COOKIE,
                exec_id: EXEC,
            },
            SCAN_FILE,
            crate::attach::image_query::CompleteEpochs {
                local: 0,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            absence_entries_mremapped(),
            scene.closure_generation(),
            absence_watched_keys(),
            absence_watched_identity(),
            |_, _| Ok(absence_watched_identity()),
            0,
        ),
        Err(crate::attach::image_query::ImageQueryRefusal::Present)
    ));
}

#[test]
fn object_journal_session_absence_withholds_positive_until_negative_commits() {
    // C1b: the positive stays withheld until the negative commits.
    // A refused negative leaves the router clean — the same
    // appearance still births once a committed negative precedes
    // it. (If the refused attempt had joined the appearance, the
    // retry would see AppearanceRejected instead of birthing.)
    use crate::attach::{BirthObservationRefusal, observe_absence_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut router = scan_router(domain);
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure.wrapping_add(1),
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::GenerationMismatch)
    );
    let mut rows = NativeBirthRows { row, control };
    observe_absence_birth(
        &mut rows,
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            0,
        ),
        scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
        &mut router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("the withheld appearance births once the negative commits");
}

#[test]
fn object_journal_session_absence_birth_refuses_stale_fence_pair() {
    // N15: a negative witness sealed under an old publication
    // fence cannot birth against a router that has advanced past
    // it, even beside a fresh appearance — the pair must be
    // current and consistent before the positive publishes, with
    // zero router joins on refusal. A fresh pair at the new fence
    // still births (no over-refusal).
    use crate::attach::{BirthObservationRefusal, observe_absence_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    // The reviewer probe shape: a stale-fence negative (fence 0)
    // beside a fresh appearance the advanced router would join as
    // New (fence 1, fault 1). Pre-fix this births; post-fix it
    // refuses before the positive publishes.
    let mut router = scan_router(domain);
    router.audit(1, 0, 0);
    assert_eq!(router.fence(), 1, "the gap advanced the fence");
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full.clone(), 1, 1),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::NegativeFenceMismatch)
    );
    assert_eq!(
        router.counters().observations,
        0,
        "the refused pair joins nothing"
    );
    assert_eq!(router.instances_minted(), 0);
    // An internally consistent but stale pair (both fences 0)
    // refuses the same way: the negative is not current.
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        observe_absence_birth(
            &mut rows,
            absence_proof(
                domain,
                COOKIE,
                SCAN_FILE,
                0,
                closure,
                absence_entries_free(),
                0
            ),
            scan_proof(domain, COOKIE, SCAN_FILE, 1, full.clone(), 0),
            &mut router,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        ),
        Err(BirthObservationRefusal::NegativeFenceMismatch)
    );
    assert_eq!(
        router.counters().observations,
        0,
        "the refused pair joins nothing"
    );
    // Control: a fresh pair at the new fence still births.
    let mut fresh_router = scan_router(domain);
    fresh_router.audit(1, 0, 0);
    let mut rows = NativeBirthRows { row, control };
    observe_absence_birth(
        &mut rows,
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            1,
        ),
        scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full.clone(), 1, 1),
        &mut fresh_router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("a current consistent pair births");
    assert_eq!(fresh_router.counters().observations, 1);
}

#[test]
fn object_journal_session_stale_negative_discards_on_gap_take() {
    // N15: the production take path discards an outstanding stale
    // negative on its gap: wiring the sealed pair, then taking
    // against the advanced router, refuses — and the refusal
    // consumes the single-shot pair, so no later take can recover
    // bootstrap through it. A fresh pair takes cleanly.
    use crate::attach::{AbsenceBirthSource, BirthObservationRefusal};
    use crate::semantics_objects::journal::BirthEvidenceSource;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let (domain, _, _, _) = admitted.journal_binding();
    let full = scan_ranges_full();
    let closure = scene.closure_generation();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut router = scan_router(domain);
    router.audit(1, 0, 0);
    let mut source = AbsenceBirthSource::over(
        NativeBirthRows { row, control },
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            0,
        ),
        scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full.clone(), 1, 1),
        &mut router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    assert_eq!(
        source.take_birth_evidence(SealCut::scripted(0, 0)),
        Err(BirthObservationRefusal::NegativeFenceMismatch)
    );
    assert_eq!(
        source.take_birth_evidence(SealCut::scripted(0, 0)),
        Err(BirthObservationRefusal::AppearanceRejected),
        "the refused take consumed the single-shot pair"
    );
    let mut fresh_router = scan_router(domain);
    fresh_router.audit(1, 0, 0);
    let mut fresh = AbsenceBirthSource::over(
        NativeBirthRows { row, control },
        absence_proof(
            domain,
            COOKIE,
            SCAN_FILE,
            0,
            closure,
            absence_entries_free(),
            1,
        ),
        scan_proof_at_fault(domain, COOKIE, SCAN_FILE, 1, full, 1, 1),
        &mut fresh_router,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    );
    fresh
        .take_birth_evidence(SealCut::scripted(0, 0))
        .expect("a current consistent pair takes");
}

#[test]
fn object_journal_session_birth_grant_binds_observed_words() {
    // C1: the grant binds the observed evidence, and the seal
    // re-checks fresh words: native truth that moved between
    // observation and seal (a scope-dirtied marker) refuses the
    // seal even though the grant attested. Fresh observation
    // itself refuses the natively dirtied row; the seal must
    // refuse the dirtied words however they arrive.
    use crate::attach::{BirthObservationRefusal, observe_exec_birth};
    use p11scope_ebpf_common::journal_marker::MARKER_DIRTY;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    let proof = scene.adapter.attest_key(&admitted).expect("key attests");
    let (row, control, _) = publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    let mut rows = NativeBirthRows { row, control };
    let (token, evidence) = observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("genuine producers observe");
    let grant = SessionBirthGrant::issue_for_native_row_test(
        &token,
        proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
        evidence,
    );
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("observed grant attests");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Native truth moved: a fresh run dirties the marker through
    // the real dirty() leaf (no admits: an admit after dirty
    // would trip the latch natively); fresh observation refuses it.
    let (dirty_row, dirty_control, _) = publisher.publish(&["0", "0", "1"]);
    assert_eq!(dirty_row.journal_bootstrap, MARKER_DIRTY);
    let mut dirty_rows = NativeBirthRows {
        row: dirty_row,
        control: dirty_control,
    };
    assert_eq!(
        observe_exec_birth(
            &mut dirty_rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::MarkerNotReady)
    );
    let moved = SessionBirthEvidence::scripted(
        (COOKIE, EXEC),
        MARKER_DIRTY,
        0,
        scene.closure_generation(),
        scene.fixture.binding().pin().start_time().unwrap(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let failure = scene
        .seal_explicit(&audit, &birth, frontier, moved)
        .expect_err("dirtied marker refuses the seal");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
}

#[test]
fn object_journal_void_preserves_unbounded_abandonment() {
    // C2: BEGIN -> collision ABANDON -> fault audit. The void must
    // preserve the staged unbounded abandonment as a permanent
    // incarnation refusal: rebirth at the void fence (even via
    // absence, which the fence would otherwise permit) never
    // recovers, and new calls never produce positive effects while
    // the abandoned provider frame remains capable.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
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
    // The void fence would otherwise permit an absence rebirth; the
    // preserved abandonment refuses the incarnation instead.
    let fence = scene.adapter.stream.consumed_through;
    let readmitted = scene.fixture.admit();
    let reproof = scene.adapter.attest_key(&readmitted).expect("key rebinds");
    assert_eq!(reproof, proof);
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let grant = SessionBirthGrant::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let retry = scene
        .seal_at(&rebirth, 8)
        .expect_err("abandoned incarnation never recovers");
    assert_eq!(retry.gap, JournalGap::DomainTainted);
    assert!(scene.model.project().objects.is_empty());
}

#[test]
fn object_journal_unlocalized_void_preserves_unbounded_abandonment() {
    // N1 twin (keyrows C1's first step): BEGIN -> collision ABANDON
    // -> unlocalized raw disposal, the `void_ingest_break` path the
    // running re-arm takes on every re-arm. The void must preserve
    // the staged unbounded abandonment before refusing every key
    // and dropping staged custody: with no key to account it, the
    // abandoned image is tainted (unknown continuing effects), so
    // the frame never rebirths.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene.adapter.refuse_disposed_raw(
        &mut scene.model,
        std::iter::empty(),
        true,
        JournalGap::Malformed,
    );
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(
        scene.adapter.image_tainted_for_test((COOKIE, EXEC)),
        "the unaccounted abandonment taints its image"
    );
    // The taint survives the re-sync above the void fence, so the
    // abandoned frame never rebirths past the loss.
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
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "the abandoned frame never rebirths"
    );
}

#[test]
fn object_journal_ingest_break_void_preserves_unbounded_abandonment() {
    // Keyrows C1 twin 1 (N1 on the reshaped path): BEGIN ->
    // collision ABANDON -> ingest-break void. The reshaped void
    // (preserve -> fence -> staged-clear, refusing no key) must
    // still preserve the staged unbounded abandonment first: with
    // no key to account it, the abandoned image is tainted, so
    // the frame never rebirths.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let consumed = scene.adapter.stream.consumed_through;
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert_eq!(
        failure.fence,
        Some(consumed),
        "the reshaped void records its fence"
    );
    assert!(
        scene.adapter.image_tainted_for_test((COOKIE, EXEC)),
        "the unaccounted abandonment taints its image on the reshaped path"
    );
    assert!(
        scene.adapter.stream.invalidated,
        "the reshaped void still invalidates the stream"
    );
    // The taint survives the re-sync above the void fence, so the
    // abandoned frame never rebirths past the loss.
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
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted),
        "the abandoned frame never rebirths"
    );
}

#[test]
fn object_journal_ingest_break_void_raises_voided_through_at_once() {
    // Like reject_audit: the ingest-break void binds future births
    // at void time, not only at the next re-sync.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let consumed = scene.adapter.stream.consumed_through;
    assert!(consumed > 0, "the void covers consumed history");
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        0,
        "nothing voided before the break"
    );
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.fence, Some(consumed), "the void records its fence");
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        consumed,
        "the void binds future births at once, like reject_audit"
    );
}
