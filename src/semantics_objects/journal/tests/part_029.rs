
/// Lost END: the preserved ordinary CALL carries the return-enriched
/// mechanism while the BEGIN keeps the entry's `MECH_NONE`. The CALL
/// still corroborates its own BEGIN, the claim (filed from that same
/// return) names it, and the bounded loss seals.
#[test]
fn object_journal_return_enriched_lost_end_corroborates_and_seals() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let (begin, end) = producer_agreement_pair("C_SignInit", |_, _| {});
    let mut scene = Scene::new(image_default());
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let JournalRecord::End(lost) = decode_journal_record(&end, &scene.descriptors).unwrap() else {
        panic!("END")
    };
    let call = lost.payload_base().event;
    assert_eq!(
        call.capture & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE,
        "the preserved CALL carries the return-read mechanism"
    );
    assert_eq!(
        scene.ingest_ordinary(call),
        JournalDisposition::ReturnObserved,
        "the enriched CALL corroborates its own BEGIN"
    );
    assert_eq!(
        scene.ingest(&abandon_bytes(
            1,
            1,
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged
    );
    let admitted = scene.fixture.admit_original_event("C_SignInit", call);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("the preserved return attests");
    let bootstrap = scene.bootstrap(proof, 0);
    let sealed = scene.seal(&bootstrap);
    assert!(
        sealed.is_ok(),
        "the lost-END claim names its BEGIN: {:?}",
        sealed.err().map(|failure| failure.gap)
    );
}

/// A later collected ordinal that is not this key's history: an
/// ordinary CALL of another image. It only advances the frontier.
fn foreign_pad(scene: &mut Scene) {
    let mut pad = ordinary_for(&begin_bytes(1, 9, function_id("C_CreateObject"), 0), 0);
    pad.image.task_cookie ^= 0x5a5a;
    assert_eq!(
        scene.ingest_ordinary(pad),
        JournalDisposition::OrdinaryCounted
    );
}

/// One sealed `C_Finalize` with return value `rv`, then a later seal
/// of the same key at an advanced frontier with nothing new for it.
fn finalize_then_later_seal(
    rv: u64,
) -> (Scene, BootstrapReceipt, Result<SealSuccess, SealFailure>) {
    let (mut scene, proof) = enriched_claim_scene(
        "C_Finalize",
        |_, facts| {
            facts.rv = rv;
        },
        |_| {},
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let first = scene
        .seal(&bootstrap)
        .expect("the C_Finalize seal certifies");
    assert_eq!(
        first.prefix.settled().len(),
        1,
        "the first seal settles C_Finalize"
    );
    foreign_pad(&mut scene);
    let later = scene.seal(&bootstrap);
    (scene, bootstrap, later)
}

/// A sealed successful `C_Finalize` completes its era: a later seal
/// (any later H0 activity in `--system`) succeeds with nothing new,
/// never `DomainEnded`, and the model counts no ended-domain gap.
#[test]
fn object_journal_sealed_finalize_completes_era() {
    let (mut scene, bootstrap, later) = finalize_then_later_seal(0);
    let later = later.unwrap_or_else(|failure| {
        panic!("a completed era seals with nothing new: {:?}", failure.gap)
    });
    assert!(later.prefix.settled().is_empty(), "nothing new is settled");
    assert!(
        !later.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::DomainEnded
            }
        )),
        "no ended-domain effect"
    );
    assert_eq!(scene.model.project().gap(ObjectGap::DomainEnded), 0);
    // Repeated later seals stay complete.
    foreign_pad(&mut scene);
    let again = scene.seal(&bootstrap);
    assert!(
        again
            .as_ref()
            .is_ok_and(|seal| seal.prefix.settled().is_empty()),
        "the completed era stays complete: {:?}",
        again.err().map(|failure| failure.gap)
    );
    assert_eq!(scene.model.project().gap(ObjectGap::DomainEnded), 0);
}

/// Twin: a `C_Finalize` whose outcome is ambiguous (GENERAL_ERROR)
/// still ends the model domain, but it proves no completion: the later
/// seal keeps today's `DomainEnded` refusal.
#[test]
fn object_journal_ambiguous_finalize_still_ends_era() {
    let (scene, _, later) = finalize_then_later_seal(pkcs11_types::CkRv::GENERAL_ERROR.0);
    let failure = later.expect_err("an ambiguous Finalize is no completed history");
    assert_eq!(failure.gap, JournalGap::DomainEnded);
    assert_eq!(scene.model.project().gap(ObjectGap::DomainEnded), 1);
}

/// Twin: a failed `C_Finalize` (an ordinary error) ends nothing; the
/// key stays live and a later seal is an ordinary empty success.
#[test]
fn object_journal_failed_finalize_keeps_era_live() {
    let (_, _, later) = finalize_then_later_seal(pkcs11_types::CkRv::ARGUMENTS_BAD.0);
    let later = later.unwrap_or_else(|failure| panic!("live era: {:?}", failure.gap));
    assert!(later.prefix.settled().is_empty());
}

/// Twin: new history for the finalized key after its completed era
/// (the client calls again) cannot be proved under the ended domain;
/// the seal keeps today's refusal (the ended model refuses the new
/// call's conversion) instead of succeeding with nothing new.
#[test]
fn object_journal_sealed_finalize_with_new_history_still_ends_era() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let (mut scene, proof) = enriched_claim_scene("C_Finalize", |_, _| {}, |_| {});
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("the C_Finalize seal certifies");
    scene.attest();
    let create = begin_bytes(1, 2, function_id("C_CreateObject"), 0);
    assert_eq!(scene.ingest(&create), JournalDisposition::BeginAdmitted);
    assert_eq!(
        scene.ingest(&end_bytes(&create, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50)),
        JournalDisposition::EndStaged
    );
    let failure = scene
        .seal(&bootstrap)
        .expect_err("new history after a completed era is not nothing new");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert_eq!(
        crate::semantics_key_use::disposition_of(failure.gap),
        crate::semantics_key_use::SealFailureDisposition::Fallback
    );
}

/// A claim on the entry's own entry-time identity that reports a
/// return this call cannot have made can never be corrected (the
/// identity is one invocation): the seal ends with a named,
/// non-retry gap and the image is tainted, never an unbounded
/// `BoundNotReady` hold. Each enriched word is covered, BEGIN-only
/// (rewrite rules) and with the END staged (exact match).
#[test]
fn object_journal_contradicting_claim_ends_seal_named() {
    use crate::semantics_key_use::{SealFailureDisposition, disposition_of};
    type Forge = fn(&mut Event);
    let cases: [(&str, &str, Forge); 6] = [
        ("C_Initialize", "session", |event| event.session = 5),
        ("C_Finalize", "session", |event| event.session = 0x9090),
        ("C_CloseAllSessions", "session", |event| event.session = 1),
        ("C_OpenSession", "rv", |event| event.rv = 5),
        ("C_SignInit", "session", |event| event.session ^= 1),
        ("C_SignInit", "capture", |event| {
            event.capture ^= capture::OUTPUT_NULL
        }),
    ];
    let mut wrong = Vec::new();
    for (name, field, forge) in cases {
        for staged_end in [false, true] {
            let (mut scene, proof) = if staged_end {
                enriched_claim_scene(name, |_, _| {}, forge)
            } else {
                begin_only_claim_scene(name, |_, _| {}, forge)
            };
            let image = (scene.fixture.image.task_cookie, scene.fixture.image.exec_id);
            let bootstrap = scene.bootstrap(proof, 0);
            let gap = scene.seal(&bootstrap).map(|_| ()).map_err(|f| f.gap);
            if gap != Err(JournalGap::ClaimUnmatched)
                || disposition_of(JournalGap::ClaimUnmatched) != SealFailureDisposition::Fallback
                || !scene.adapter.is_tainted(image)
            {
                wrong.push(format!("{name} {field} end={staged_end}: {gap:?}"));
            }
            // No retry loop: the next seal also refuses without holding.
            let again = scene.seal(&bootstrap).map(|_| ()).map_err(|f| f.gap);
            if again.is_ok() || again == Err(JournalGap::BoundNotReady) {
                wrong.push(format!("{name} {field} end={staged_end} again: {again:?}"));
            }
        }
        // Healthy twin: the producer's own return names its BEGIN.
        let (mut scene, proof) = enriched_claim_scene(name, |_, _| {}, |_| {});
        let bootstrap = scene.bootstrap(proof, 0);
        if let Err(failure) = scene.seal(&bootstrap) {
            wrong.push(format!("{name} healthy: {:?}", failure.gap));
        }
    }
    assert!(wrong.is_empty(), "contradictions end named: {wrong:#?}");
}

/// An unclaimed staged call whose END's H0 position the audit shows
/// disposed (clean H3 coverage below the allocation watermark) can
/// never be claimed later: the seal ends named. Twins: the same call
/// while its position is still pending, uncovered or without a
/// collected origin keeps waiting (`BoundNotReady`).
#[test]
fn object_journal_unclaimed_entry_past_audit_bound_ends_named() {
    use super::joint_driver::CollectedCallOrigin;
    // (origin position, h0_below, pending floor, expected)
    let cases: [(Option<u64>, u64, Option<u64>, JournalGap); 5] = [
        (Some(3), 20, None, JournalGap::ClaimUnmatched),
        (Some(3), 3, None, JournalGap::BoundNotReady),
        // An admission still pending at its position holds in H3.
        (Some(3), 20, Some(3), JournalGap::H3Pending),
        (Some(30), 20, None, JournalGap::BoundNotReady),
        (None, 20, None, JournalGap::BoundNotReady),
    ];
    let mut wrong = Vec::new();
    for (origin, h0_below, pending_floor, expected) in cases {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let (begin, end) = producer_agreement_pair("C_SignInit", |_, _| {});
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        let staged = *scene.adapter.staged.open.keys().next().expect("staged");
        scene
            .adapter
            .staged.open
            .get_mut(&staged)
            .expect("staged")
            .collected_origin = origin.map(CollectedCallOrigin::scripted);
        let staged_max = scene.fixture.next_token.max(h0_below.saturating_sub(1));
        let audit = JournalAuditReceipt::scripted_h0(
            7,
            7,
            None,
            0,
            H3DispositionEvidence::scripted_clean_pending(staged_max, pending_floor),
            scene.closure_generation(),
            h0_below,
        );
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
        let gap = scene
            .seal_explicit(&audit, &bootstrap, frontier, fresh)
            .map(|_| ())
            .map_err(|failure| failure.gap);
        if gap != Err(expected) {
            wrong.push(format!(
                "origin {origin:?} below {h0_below} floor {pending_floor:?}: {gap:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "past-audit unclaimed entries: {wrong:#?}");
}

/// The END of a successful `C_OpenSession` carries the returned
/// handle (read at return under allowlist v1, validated by the
/// BEGIN/END agreement), so the sealed open mints an opened session
/// with no `output_unreadable` gap. Twins: a failed open and an OK
/// whose return read failed (`SESSION_NONE`) mint nothing; the
/// unreadable one keeps its honest gap.
#[test]
fn object_journal_open_session_seals_its_returned_handle() {
    use crate::semantics_objects::SessionOrigin;
    use p11scope_ebpf_common::SESSION_NONE;
    type Rewrite = fn(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    );
    // (case, rewrite, opened sessions, output_unreadable gaps)
    let cases: [(&str, Rewrite, usize, u64); 3] = [
        ("returned-handle", |_, _| {}, 1, 0),
        (
            "failed-rv",
            |_, facts| {
                facts.rv = 5;
                facts.session = SESSION_NONE;
            },
            0,
            0,
        ),
        (
            "return-unreadable-word",
            |_, facts| facts.session = SESSION_NONE,
            0,
            1,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, rewrite, opened, unreadable) in cases {
        let (mut scene, proof) = enriched_claim_scene("C_OpenSession", rewrite, |_| {});
        let bootstrap = scene.bootstrap(proof, 0);
        if let Err(failure) = scene.seal(&bootstrap) {
            wrong.push(format!("{case}: seal {:?}", failure.gap));
            continue;
        }
        let projection = scene.model.project();
        let seen = projection
            .sessions
            .iter()
            .filter(|view| view.origin == SessionOrigin::Opened)
            .count();
        let gaps = projection.gap(ObjectGap::OutputUnreadable);
        if (seen, gaps) != (opened, unreadable) {
            wrong.push(format!("{case}: opened {seen} output_unreadable {gaps}"));
        }
    }
    assert!(wrong.is_empty(), "OpenSession outputs: {wrong:#?}");
}

/// Attribution of the scene's one staged entry under `proof`'s key.
fn staged_attribution(scene: &Scene, proof: JournalDomainProof) -> CallAttribution {
    let entry = scene.adapter.staged.open.values().next().expect("staged BEGIN");
    let live = scene.adapter.live_keys_for_image(entry.image);
    scene
        .adapter
        .attribute_call(proof.key, &shape_of_entry(entry), &live)
}

/// A production BEGIN (no END yet) and one H0 admission whose return
/// `forge` may change: isolates the BEGIN-side rewrite rules.
fn begin_only_claim_scene(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
    forge: impl FnOnce(&mut Event),
) -> (Scene, JournalDomainProof) {
    let (begin, end) = producer_agreement_pair(name, rewrite);
    let mut scene = Scene::new(image_default());
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let JournalRecord::End(staged) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let mut returned = staged.payload_base().event;
    forge(&mut returned);
    let admitted = scene.fixture.admit_original_event(name, returned);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("the forged return still attests a key");
    (scene, proof)
}

/// Each enriched word has a healthy twin (the producer's own return
/// names the BEGIN: Mine) and mismatch twins (a return the producer
/// could not have made from this BEGIN: Unclaimed, and the seal holds
/// rather than converting another call's claim).
#[test]
fn object_journal_enriched_claim_mismatch_stays_unclaimed() {
    use p11scope_ebpf_common::SESSION_NONE;
    type Rewrite = fn(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    );
    type Forge = fn(&mut Event);
    let cases: [(&str, &str, Rewrite, Forge); 12] = [
        // Absent session: only SESSION_NONE (or OpenSession's handle).
        (
            "C_Initialize",
            "session-not-none",
            |_, _| {},
            |event| {
                event.session = 5;
            },
        ),
        (
            "C_Finalize",
            "session-not-none",
            |_, _| {},
            |event| {
                event.session = 0x9090;
            },
        ),
        (
            "C_CloseAllSessions",
            "session-handle",
            |_, _| {},
            |event| {
                event.session = 1;
            },
        ),
        // OpenSession's output needs an OK (or 0x204) return.
        (
            "C_OpenSession",
            "handle-on-failure",
            |_, _| {},
            |event| {
                event.rv = 5;
            },
        ),
        // A non-sessionless call keeps its session exact.
        (
            "C_SignInit",
            "session-changed",
            |_, _| {},
            |event| {
                event.session ^= 1;
            },
        ),
        // Mechanism read at return needs a mechanism-allowing rv.
        (
            "C_SignInit",
            "mechanism-on-failure",
            |_, _| {},
            |event| {
                event.rv = 5;
            },
        ),
        // Only mechanism-state and read-failure bits may change.
        (
            "C_SignInit",
            "output-bits-changed",
            |_, _| {},
            |event| {
                event.capture ^= capture::OUTPUT_NULL;
            },
        ),
        // A NULL mechanism state is never a return rewrite.
        (
            "C_SignInit",
            "mechanism-null",
            |_, _| {},
            |event| {
                event.capture =
                    (event.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NULL;
            },
        ),
        // UNREADABLE at return keeps the sentinel and the failure bit.
        (
            "C_SignInit",
            "unreadable-with-word",
            |_, _| {},
            |event| {
                event.capture = (event.capture & !capture::MECHANISM_MASK)
                    | capture::MECHANISM_UNREADABLE
                    | capture::ARG_READ_FAILURE;
            },
        ),
        // Identity words stay exact: another entry time or flags word
        // is another call.
        (
            "C_SignInit",
            "entry-time",
            |_, _| {},
            |event| {
                event.duration_ns += 1;
            },
        ),
        (
            "C_OpenSession",
            "flags",
            |_, _| {},
            |event| {
                event.flags ^= 1;
            },
        ),
        (
            "C_Initialize",
            "user-type",
            |_, _| {},
            |event| {
                event.user_type ^= 1;
            },
        ),
    ];
    // Every case runs; the failures are reported together.
    let mut wrong = Vec::new();
    for (name, shape, rewrite, forge) in cases {
        let (scene, proof) = begin_only_claim_scene(name, rewrite, |_| {});
        let healthy = staged_attribution(&scene, proof);
        let (mut scene, proof) = begin_only_claim_scene(name, rewrite, forge);
        let forged = staged_attribution(&scene, proof);
        // A forged return on the BEGIN's own entry-time identity
        // contradicts it for good: the seal ends named. A forge that
        // moved the identity leaves the BEGIN's own claim still able
        // to arrive: the seal holds.
        let contradicted = {
            let entry = scene.adapter.staged.open.values().next().expect("staged BEGIN");
            scene
                .adapter
                .identity_claimed(&shape_of_entry(entry).identity)
        };
        let expected = if contradicted {
            JournalGap::ClaimUnmatched
        } else {
            JournalGap::BoundNotReady
        };
        let bootstrap = scene.bootstrap(proof, 0);
        let sealed = scene.seal(&bootstrap).map(|_| ()).map_err(|hold| hold.gap);
        if healthy != CallAttribution::Mine
            || forged != CallAttribution::Unclaimed
            || sealed != Err(expected)
        {
            wrong.push(format!("{name} {shape}: {healthy:?} {forged:?} {sealed:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "healthy twins name their BEGIN, forged returns stay Unclaimed and end named or hold: {wrong:#?}"
    );
    // The absent-session healthy twin really is a rewrite.
    let (scene, _) = begin_only_claim_scene("C_Initialize", |_, _| {}, |_| {});
    let entry = scene.adapter.staged.open.values().next().unwrap();
    assert_eq!(entry.begin.session_word(), 0);
    assert_eq!(
        scene
            .adapter
            .claim_store.claims
            .values()
            .next()
            .unwrap()
            .values()
            .next()
            .unwrap()[0]
            .returned
            .session,
        SESSION_NONE
    );
}

/// H9 binds a sealed call to its staged head by admission, function,
/// session and mechanism class. The sealed class is the BEGIN's
/// entry-time one and the head carries the return-time S1 words, so
/// the binding allows exactly the producer's class-level rewrites and
/// nothing else.
#[test]
fn object_journal_sealed_call_matches_return_enriched_head() {
    for name in [
        "C_Initialize",
        "C_Finalize",
        "C_CloseAllSessions",
        "C_OpenSession",
        "C_SignInit",
    ] {
        let (mut scene, proof) = enriched_claim_scene(name, |_, _| {}, |_| {});
        let returned = scene.adapter.staged.open.values().next().unwrap().end.unwrap();
        let returned = returned.end.payload_base().event;
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("the enriched call seals");
        let call = &success.prefix.settled()[0];
        let function = function_id(name);
        let head = call.key.admission();
        assert!(
            call.matches_head(function, returned.session, returned.capture, head),
            "{name}: the sealed call binds its own return-enriched head"
        );
        assert!(
            !call.matches_head(function, returned.session, returned.capture, head + 1),
            "{name}: another admission never binds"
        );
        if name != "C_OpenSession" {
            assert!(
                !call.matches_head(function, returned.session ^ 1, returned.capture, head),
                "{name}: only SESSION_NONE or the call's own session"
            );
        }
        let null = (returned.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NULL;
        assert!(
            !call.matches_head(function, returned.session, null, head),
            "{name}: a NULL mechanism is never a return rewrite"
        );
        if name != "C_SignInit" {
            let value = (returned.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_VALUE;
            assert!(
                !call.matches_head(function, returned.session, value, head),
                "{name}: no mechanism argument, no mechanism read at return"
            );
        }
    }
}

/// The END corroborates the claim's full return-time fingerprint
/// exactly: a claim that agrees with the BEGIN's rewrite rules but
/// reports another mechanism word than the staged END is not this
/// call's claim.
#[test]
fn object_journal_enriched_claim_must_match_staged_end_exactly() {
    let (scene, proof) = enriched_claim_scene("C_SignInit", |_, _| {}, |_| {});
    assert_eq!(staged_attribution(&scene, proof), CallAttribution::Mine);
    let (mut scene, proof) = enriched_claim_scene(
        "C_SignInit",
        |_, _| {},
        |event| {
            event.mechanism += 1;
        },
    );
    assert_eq!(
        staged_attribution(&scene, proof),
        CallAttribution::Unclaimed,
        "another returned mechanism than the END"
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let ended = scene
        .seal(&bootstrap)
        .expect_err("the END contradicts the claim");
    // The claim on this entry-time identity can never name it, so
    // the seal ends named rather than waiting for a claim.
    assert_eq!(ended.gap, JournalGap::ClaimUnmatched);
}

/// Two staged BEGINs identical at entry (same thread word, same entry
/// time, every identity word) never share one claim: with one
/// admission neither converts, and with two admissions the claim
/// store taints the image by name.
#[test]
fn object_journal_identical_entry_begins_never_share_a_claim() {
    let (first, first_end) = producer_agreement_pair("C_SignInit", |_, _| {});
    let mut second = first;
    // Another native key (thread 2), same invocation identity.
    put_u64(&mut second, 8, 2);
    for admissions in [1usize, 2] {
        let mut scene = Scene::new(image_default());
        assert_eq!(scene.ingest(&first), JournalDisposition::BeginAdmitted);
        assert_eq!(scene.ingest(&second), JournalDisposition::BeginAdmitted);
        let JournalRecord::End(staged) =
            decode_journal_record(&first_end, &scene.descriptors).unwrap()
        else {
            panic!("END")
        };
        let returned = staged.payload_base().event;
        let mut proof = None;
        for _ in 0..admissions {
            let admitted = scene.fixture.admit_original_event("C_SignInit", returned);
            proof = Some(scene.adapter.attest_key(&admitted).expect("binds"));
        }
        let bootstrap = scene.bootstrap(proof.unwrap(), 0);
        let failure = scene
            .seal(&bootstrap)
            .expect_err("one identity never converts two BEGINs");
        // One admission can name only one of the two: the other can
        // never be claimed (a second claim on one identity taints), so
        // the seal ends named instead of holding BoundNotReady.
        let expected = if admissions == 1 {
            JournalGap::ClaimUnmatched
        } else {
            JournalGap::ImageTainted
        };
        assert_eq!(failure.gap, expected, "{admissions} admissions");
        assert!(
            scene
                .adapter
                .staged.open
                .values()
                .all(|entry| entry.converted_ticket.is_none()),
            "{admissions} admissions: nothing converted"
        );
    }
}

#[test]
fn object_journal_c2_original_interval_refusals_preserve_s1() {
    use crate::semantics_edge::EdgeSemantics;
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignUpdate");
    let begin = begin_bytes(1, 1, function, 0);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    let valid = original_for_validated_begin(&native);
    for invalid in 0..4 {
        let mut event = valid;
        match invalid {
            0 => event.duration_ns = 0,
            1 => {
                event.ts_ns = 10;
                event.duration_ns = 11;
            }
            2 => event.pid_tgid &= 0xffff_ffff_0000_0000,
            _ => event.pid_tgid &= 0xffff_ffff,
        }
        let admitted = scene.fixture.admit_original_event("C_SignUpdate", event);
        assert!(admitted.journal_call_fingerprint().is_none());
        scene.adapter.attest_key(&admitted).unwrap();
        assert_eq!(scene.adapter.claim_store.claim_counts, 0);
        let mut edge = EdgeSemantics::default();
        edge.observe(admitted.s1_facts());
        assert_eq!(
            edge.calls(),
            1,
            "refusing Joint identity preserves definite S1 input"
        );
    }
}

#[test]
fn object_journal_c2_native_end_interval_mismatch_keeps_claim() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_SignUpdate"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 50);
    let JournalRecord::End(native) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_SignUpdate", native.payload_base().event);
    let proof = scene.adapter.attest_key(&admitted).unwrap();
    scene.ingest(&begin);
    scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 60));
    let claims = scene.adapter.claim_store.claims.clone();
    let failure = scene
        .seal(&scene.bootstrap(proof, 0))
        .expect_err("a different original END interval is not this admission");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(scene.adapter.claim_store.claims, claims);
}

#[test]
fn object_journal_c2_missing_end_pending_physical_return_is_not_completion() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    let mut event = original_for_validated_begin(&native);
    event.rv = pkcs11_types::CkRv::PENDING.0;
    let admitted = scene.fixture.admit_original_event("C_SignInit", event);
    let proof = scene.adapter.attest_key(&admitted).unwrap();
    scene.ingest(&begin);
    let seal = scene
        .seal(&scene.bootstrap(proof, 0))
        .expect("original physical return identifies this open native invocation");
    assert_eq!(seal.prefix.settled().len(), 1);
    assert_eq!(
        seal.prefix.settled()[0].key.admission(),
        admitted.h0_ordinal()
    );
    assert!(seal.prefix.settled()[0].end_cut.is_none());
    assert_eq!(
        scene.adapter.thread_order.physical_return_floors[&native.pid_tgid()],
        event.ts_ns
    );
    let mut edge = crate::semantics_edge::EdgeSemantics::default();
    edge.observe(admitted.s1_facts());
    assert_eq!(
        edge.completed(),
        0,
        "physical return is never semantic completion"
    );
}

#[test]
fn object_journal_c2_guard_stays_bounded_through_100k_calls() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignUpdate");
    let bootstrap = scene.bootstrap(proof, 0);
    let function = function_id("C_SignUpdate");
    for sequence in 1..=100_000 {
        if sequence != 1 {
            scene.attest_function("C_SignUpdate");
        }
        let begin = begin_bytes(1, sequence, function, 0);
        let cut = scene.adapter.stream.consumed_through + 1;
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        let seal = scene
            .seal(&bootstrap)
            .expect("healthy namespace never hits a lifetime call cap");
        assert_eq!(seal.prefix.settled().len(), 1);
        assert_eq!(
            seal.prefix.settled()[0].key.admission(),
            scene.paired_admissions[&cut]
        );
        assert_eq!(scene.adapter.thread_order.floors.len(), 1);
        assert_eq!(scene.adapter.thread_order.physical_return_floors.len(), 1);
        assert_eq!(scene.adapter.claim_store.claim_counts, 0);
        assert!(scene.adapter.staged.open.is_empty());
        assert!(scene.adapter.staged.refused.is_empty());
    }
}

#[test]
fn object_journal_c2_retained_outer_survives_inner_return_fence() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignUpdate");
    let bootstrap = scene.bootstrap(proof, 0);
    let function = function_id("C_SignUpdate");
    let outer = begin_bytes(1, 1, function, 0);
    scene.ingest(&outer);
    // Original physical API return is admitted even though the
    // native END is delayed. This is algorithm-level late delivery.
    scene
        .seal(&bootstrap)
        .expect("outer START converts from its original return");
    for sequence in 2..=100 {
        scene.attest_function("C_SignUpdate");
        let begin = begin_bytes(1, sequence, function, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        scene
            .seal(&bootstrap)
            .expect("bounded inner wave advances the physical floor");
    }
    let floor = scene.adapter.thread_order.physical_return_floors[&invocation_pid(1)];
    assert!(floor > invocation_entry_ns(1, 1) + 100);
    // END retains the exact original physical interval, rather than
    // replacing it with delivery time after the inner calls.
    scene.ingest(&end_bytes_absent(&outer, 0, ENTRY_NS + 100));
    scene
        .seal(&bootstrap)
        .expect("retained outer completes below the advanced floor");
    assert!(scene.adapter.staged.open.is_empty());
    assert_eq!(
        scene.adapter.thread_order.physical_return_floors[&invocation_pid(1)],
        floor
    );
    assert_eq!(scene.adapter.thread_order.physical_return_floors.len(), 1);
}

#[test]
fn object_journal_conversion_attributes_per_call_authority() {
    // C4: two provider instances share one image. Each key converts
    // only the calls its own admission authority names; a seal never
    // attributes a sibling instance's calls to whichever key seals
    // first.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    const OTHER_SESSION: u64 = 0x2222_2222_2222_2222;
    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let mut other = AttestationFixture::new(image_default());
    let proof_b = scene
        .adapter
        .attest_key(&other.admit_session(OTHER_SESSION))
        .expect("second key attests");
    assert_ne!(proof_a, proof_b);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    let mut second = begin_bytes(2, 1, create, 0);
    put_u64(&mut second, 80, OTHER_SESSION);
    scene.admit_other_end(
        &mut other,
        "C_CreateObject",
        &end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60),
    );
    scene.ingest(&second);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let bootstrap_a = scene.bootstrap(proof_a, 0);
    let sealed_a = scene.seal(&bootstrap_a).expect("first key seals");
    assert_eq!(sealed_a.prefix.settled().len(), 1);
    assert_eq!(sealed_a.prefix.settled()[0].begin_cut, 1);
    let bootstrap_b = scene.bootstrap(proof_b, 0);
    let sealed_b = scene.seal(&bootstrap_b).expect("second key seals its call");
    assert_eq!(sealed_b.prefix.settled().len(), 1);
    assert_eq!(sealed_b.prefix.settled()[0].begin_cut, 2);
}
