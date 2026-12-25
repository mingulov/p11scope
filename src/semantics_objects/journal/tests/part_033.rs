
/// Seal-stage diagnostics through a real seal: a refused begin
/// whose bound lacks its corroborating return waits
/// `RefusedReturnPending` and counts exactly that gate. No
/// terminal waits here, so the frame advances this wait purely
/// on its wait half. No frame seam test stages this wait:
/// refused begins need capacity overflow (policy: 4,096 open
/// calls), unreachable in the frame fixture.
#[test]
fn seal_stage_refused_return_pending_counts_through_seal() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    let create = function_id("C_CreateObject");
    let mut first = begin_bytes(1, 1, create, 0);
    put_u64(&mut first, 80, 0x1111_1111_1111_1111);
    scene.ingest(&first);
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::BeginRefusedCapacity
    );
    // A foreign return never corroborates this invocation.
    let mut foreign = ordinary_for(&second, 0);
    foreign.image.exec_id ^= 0x0F0F_0F0F_0F0F_0F0F;
    assert_eq!(
        scene.ingest_ordinary(foreign),
        JournalDisposition::OrdinaryCounted
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let unready = scene
        .seal(&bootstrap)
        .expect_err("foreign witness leaves the bound unready");
    assert_eq!(unready.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::RefusedReturnPending,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "a refused bound is input, not a terminal"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::RefusedReturnPending,
    );
}

/// Seal-stage diagnostics through real seals: a stopped adapter
/// never seals (counts `Stopped`), and an invalidated adapter
/// refuses (counts `AdapterInvalidated`).
#[test]
fn seal_stage_stopped_and_invalidated_count_through_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let create = function_id("C_CreateObject");
    // Stopped: a healthy seal first (pairing its claims), then
    // the adapter stops and every later seal refuses. The
    // refusing seals go through `seal_explicit` with a
    // pre-stop audit: pairing new claims on a stopped adapter
    // refuses before any seal runs.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("healthy history seals");
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    scene.adapter.stop(&mut scene.model);
    let retry = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("stopped adapter never seals");
    assert_eq!(retry.gap, JournalGap::Stopped);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[(SealStageGate::Success, 1), (SealStageGate::Stopped, 1)],
    );
    // Invalidated: a healthy seal first, then the adapter
    // invalidates and every later seal refuses.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("healthy history seals");
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    scene.adapter.stream.invalidated = true;
    let refused = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("invalidated adapter refuses");
    assert_eq!(refused.gap, JournalGap::AdapterInvalidated);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::AdapterInvalidated, 1),
        ],
    );
}

/// Seal-stage diagnostics through a real seal: a frontier past
/// the consumed history refuses `FrontierRegression` at the
/// wrapper and counts exactly that gate.
#[test]
fn seal_stage_frontier_regression_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    let beyond = ConsumptionOrdinal(frontier.0 + 10);
    let refused = scene
        .seal_explicit(&audit, &bootstrap, beyond, fresh)
        .expect_err("frontier past consumed history refuses");
    assert_eq!(refused.gap, JournalGap::FrontierRegression);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::FrontierRegression,
    );
}

/// Seal-stage diagnostics through a real seal: a foreign drain
/// presented first refuses `DrainMismatch` and counts exactly
/// that gate, consuming nothing.
#[test]
fn seal_stage_drain_mismatch_counts_through_seal() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let bootstrap = scene.bootstrap(proof, 0);
    // FOREIGN FIRST with no setup at all: EVENTS 9 presented before
    // any grant mints refuses and consumes nothing.
    let foreign = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(vec![foreign.to_vec()], 1),
        9,
    );
    let refused = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((refused.ingested, refused.ordinary), (0, 0));
    let mut source = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(0));
    let audit = JournalAuditReceipt::collect(&refused, &mut source, scene.closure_generation());
    let frontier = scene.adapter.consumed_frontier();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    let failure = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("first-presented foreign drain refuses");
    assert_eq!(failure.gap, JournalGap::DrainMismatch);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::DrainMismatch,
    );
}

/// Seal-stage diagnostics through real seals: a forged return on
/// a call's own entry-time identity (the session is enrichment,
/// not identity) ends the seal named (`ClaimUnmatched`, tainting
/// the image) and counts its gate; the next seal then refuses on
/// the tainted image, counting `ImageTainted`.
#[test]
fn seal_stage_claim_unmatched_and_image_tainted_count_through_seals() {
    let (mut scene, proof) =
        begin_only_claim_scene("C_SignInit", |_, _| {}, |event| event.session ^= 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let ended = scene
        .seal(&bootstrap)
        .expect_err("a forged return ends the seal named");
    assert_eq!(ended.gap, JournalGap::ClaimUnmatched);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::ClaimUnmatched,
    );
    let refused = scene
        .seal(&bootstrap)
        .expect_err("the tainted image refuses the next seal");
    assert_eq!(refused.gap, JournalGap::ImageTainted);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::ClaimUnmatched, 1),
            (SealStageGate::ImageTainted, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: a model capacity
/// refusal on the conversion path fails the seal closed as
/// `ModelRefused` and counts its gate after the earlier success.
#[test]
fn seal_stage_model_refused_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    // Shrink ONLY the model: the journal stages every begin, the
    // model holds two pending calls.
    scene.model = ObjectSemantics::with_limits(crate::semantics_objects::ObjectLimits {
        pending_calls: 2,
        ..crate::semantics_objects::ObjectLimits::policy()
    });
    let proof = scene.attest_calls(4);
    let create = function_id("C_CreateObject");
    // One creation settles first: its live view is what the later
    // refusal retires.
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creation seals");
    // Three opens convert into two model slots: the third begin
    // refuses capacity on the conversion path.
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.ingest(&begin_bytes(1, 3, create, 0));
    scene.ingest(&begin_bytes(1, 4, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("model capacity refuses the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::ModelRefused, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: a receipt cut below
/// the void fence refuses `BootstrapMismatch` through the fence
/// arm and counts the `BelowFence` gate (the voiding seal itself
/// counts no stage gate: audit voids stay in void telemetry).
#[test]
fn seal_stage_below_fence_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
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
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    let scripted = BootstrapReceipt::scripted(
        x_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::BelowFence,
    );
}

/// Seal-stage diagnostics through real seals: a receipt from a
/// retired closure generation refuses `ClosureStale` and counts
/// its gate after the earlier success.
#[test]
fn seal_stage_closure_stale_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy history seals under the observed sealing generation.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("observed-closure seal passes");
    // A later sealing advances the closure, retiring old audits
    // and old receipts alike.
    let aux = AttestationFixture::new(image_default());
    let advanced = aux.attachment().generation();
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    let frontier = scene.adapter.consumed_frontier();
    let fresh_audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        advanced,
    );
    let refused = scene
        .seal_explicit(
            &fresh_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stale receipt refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::ClosureStale, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: an ambiguous
/// `C_Finalize` ends its era without proving completion, so the
/// later seal refuses `DomainEnded` and counts its gate after the
/// earlier success.
#[test]
fn seal_stage_domain_ended_counts_through_seal() {
    let (scene, _, later) = finalize_then_later_seal(pkcs11_types::CkRv::GENERAL_ERROR.0);
    let failure = later.expect_err("an ambiguous Finalize is no completed history");
    assert_eq!(failure.gap, JournalGap::DomainEnded);
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[(SealStageGate::Success, 1), (SealStageGate::DomainEnded, 1)],
    );
}

/// A failed fresh-evidence take reports its refusal on the
/// seal failure: the gap stays bootstrap mismatch (the pinned
/// contract), while the refusal routes delivery (transient takes
/// retry with staging intact, permanent take facts keep the
/// prompt fallback).
#[test]
fn seal_failed_take_reports_its_refusal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct FailingBirthSource(crate::attach::BirthObservationRefusal);

    impl BirthEvidenceSource for FailingBirthSource {
        fn take_birth_evidence(
            &mut self,
 _cut: crate::semantics_objects::journal::SealCut,
        ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
            Err(self.0)
        }
    }

    for refusal in [
        crate::attach::BirthObservationRefusal::CurrentPartition,
        crate::attach::BirthObservationRefusal::MarkerNotReady,
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        let cell = ScriptedFaultCell::steady(audit.fault_after);
        let mut failing = FailingBirthSource(refusal);
        let failure = scene
            .adapter
            .seal(
                &mut scene.model,
                &audit,
                &bootstrap,
                frontier,
                &mut failing,
                &cell,
            )
            .expect_err("failed take refuses");
        assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
        assert_eq!(
            failure.take_failed,
            Some(refusal),
            "a failed take reports its refusal"
        );
    }
}

/// Delivery disposition retries a contention-failed take and
/// keeps every other failure on its gap's disposition: a
/// permanent take fact (an unreadable row, a poisoned marker,
/// lost custody) keeps the prompt fallback.
#[test]
fn seal_failure_delivery_disposition_retries_partition_take() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_key_use::SealFailureDisposition;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    assert_eq!(
        failure(
            JournalGap::BootstrapMismatch,
            Some(Refusal::CurrentPartition)
        )
        .delivery_disposition(),
        SealFailureDisposition::Retry,
    );
    for refusal in [
        Refusal::RowUnreadable,
        Refusal::MarkerNotReady,
        Refusal::CustodyLost,
        Refusal::Stopped,
        Refusal::AuthorityExhausted,
        Refusal::CoverageFailed,
        Refusal::HooksMoved,
    ] {
        assert_eq!(
            failure(JournalGap::BootstrapMismatch, Some(refusal)).delivery_disposition(),
            SealFailureDisposition::Fallback,
            "{refusal:?} keeps the prompt fallback"
        );
    }
    assert_eq!(
        failure(JournalGap::BootstrapMismatch, None).delivery_disposition(),
        SealFailureDisposition::Fallback,
    );
    assert_eq!(
        failure(JournalGap::H3Loss, None).delivery_disposition(),
        SealFailureDisposition::HistoryLoss,
    );
}

/// Delivery disposition keeps the prompt fallback for a take
/// that failed on a definitively stale retained witness: the
/// seal reuses the same witness every retry, so the mismatch
/// can never heal by retrying. Only contention/deadline takes
/// retry; the gap stays bootstrap mismatch either way.
#[test]
fn seal_failure_delivery_disposition_falls_back_stale_witness() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_key_use::SealFailureDisposition;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    assert_eq!(
        failure(
            JournalGap::BootstrapMismatch,
            Some(Refusal::RetainedWitnessMismatch)
        )
        .delivery_disposition(),
        SealFailureDisposition::Fallback,
        "a stale retained witness keeps the prompt fallback"
    );
    assert_eq!(
        failure(
            JournalGap::BootstrapMismatch,
            Some(Refusal::CurrentPartition)
        )
        .delivery_disposition(),
        SealFailureDisposition::Retry,
        "a contended take still retries"
    );
}

/// Delivery disposition routes the take sub-causes: contention,
/// deadline and live races retry with staging intact, while a
/// witness whose truth broke keeps the prompt fallback (only a
/// fresh birth can attribute again).
#[test]
fn seal_failure_delivery_disposition_routes_take_subcauses() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_key_use::SealFailureDisposition;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    for refusal in [
        Refusal::EpochDrift,
        Refusal::TakeDeadline,
        Refusal::SessionBorrowed,
    ] {
        assert_eq!(
            failure(JournalGap::BootstrapMismatch, Some(refusal)).delivery_disposition(),
            SealFailureDisposition::Retry,
            "{refusal:?} retries with staging intact"
        );
    }
    for refusal in [Refusal::CaptureDrift, Refusal::WitnessStale] {
        assert_eq!(
            failure(JournalGap::BootstrapMismatch, Some(refusal)).delivery_disposition(),
            SealFailureDisposition::Fallback,
            "{refusal:?} keeps the prompt fallback"
        );
    }
}

#[test]
fn object_journal_seal_rechecks_fresh_birth_evidence() {
    // C1: the seal re-verifies FRESH Session birth evidence, not just
    // the attest-time grant. Native truth that moved between
    // attestation and seal (dirtied marker, tripped latch, lost
    // custody, rebound image, generation moved past the closure)
    // refuses the seal even though the grant attested.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    fn sealed_scene() -> (Scene, BootstrapReceipt) {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let grant = SessionBirthGrant::scripted(
            proof,
            BirthKind::ExecMarker,
            0,
            scene.closure_generation(),
        );
        let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("grant attests");
        (scene, birth)
    }
    use p11scope_ebpf_common::journal_marker::{MARKER_DIRTY, MARKER_UNPUBLISHED, ready_word};
    let image = (COOKIE, EXEC);
    let ready = ready_word(EXEC);
    // Fresh evidence matching the grant seals.
    let (mut scene, birth) = sealed_scene();
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let fresh = SessionBirthEvidence::scripted(image, ready, 0, scene.closure_generation(), 1);
    scene
        .seal_explicit(&audit, &birth, frontier, fresh)
        .expect("fresh evidence seals");
    // Each post-attestation corruption refuses the seal (each
    // scene seals under its own closure, so the fresh words are
    // built against that scene's generation).
    for corrupt in 0..6 {
        let (mut scene, birth) = sealed_scene();
        let closure = scene.closure_generation();
        let fresh = match corrupt {
            0 => SessionBirthEvidence::scripted(image, MARKER_DIRTY, 0, closure, 1),
            1 => SessionBirthEvidence::scripted(image, ready, 1, closure, 1),
            2 => SessionBirthEvidence::scripted(image, ready, 0, closure, 0),
            3 => SessionBirthEvidence::scripted((COOKIE + 1, EXEC), ready, 0, closure, 1),
            4 => SessionBirthEvidence::scripted(image, MARKER_UNPUBLISHED, 0, closure, 1),
            _ => SessionBirthEvidence::scripted(image, ready, 0, closure.wrapping_add(1), 1),
        };
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        let failure = scene
            .seal_explicit(&audit, &birth, frontier, fresh)
            .expect_err("moved native truth refuses the seal");
        assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    }
}

// ---- Paid, versioned production-seal scan ----

/// One scene staged for a production seal: `calls` healthy create
/// calls on distinct threads, their claims prepared and the
/// collection audited once.
fn metered_seal_scene(calls: usize) -> (Scene, BootstrapReceipt, JournalAuditReceipt) {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=calls as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let proof = scene.attest_calls(calls);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.install_observed_closure();
    scene.prepare_claims();
    let audit = scene.audit();
    let cell = ScriptedFaultCell::steady(audit.fault_after);
    scene
        .adapter
        .audit_collected(&mut scene.model, &audit, &cell)
        .expect("clean collection audits");
    (scene, bootstrap, audit)
}

/// One bounded production seal poll on a held scan.
fn metered_seal_poll(
    scene: &mut Scene,
    audit: &JournalAuditReceipt,
    bootstrap: &BootstrapReceipt,
    barrier: &mut SealBarrierState,
    budget: &mut usize,
) -> SealAttempt {
    scene.adapter.sealing.seal_wait.set(SealWait::None);
    scene.adapter.sealing.seal_awaits_terminal.set(false);
    let frontier = scene.adapter.consumed_frontier();
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(bootstrap));
    let mut pools = SealPools::shared(budget);
    scene.adapter.seal_domain_inner(
        &mut scene.model,
        audit,
        bootstrap,
        frontier,
        &mut births,
        None,
        barrier,
        &mut pools,
    )
}

/// One direct scan step under the scene's key and frontier.
fn metered_scan(
    scene: &Scene,
    audit: &JournalAuditReceipt,
    bootstrap: &BootstrapReceipt,
    state: &mut SealBarrierState,
    budget: usize,
) -> (BarrierCheck, usize) {
    let before = scene.adapter.barrier_row_visits_for_test();
    let mut budget = budget;
    let check = scene.adapter.scan_seal_inputs(
        state,
        scene.adapter.consumed_frontier().0,
        &mut budget,
        bootstrap.proof().key,
        bootstrap.birth_cut(),
        audit,
        SealScanMode::Seal,
    );
    (check, scene.adapter.barrier_row_visits_for_test() - before)
}

/// Finding 1: a one-credit conversion on a table past one slice pays
/// every row, identity and prepaid application unit one per poll;
/// the deciding poll visits no row and debits no scan unit, and the
/// application's own row visits never exceed what was prepaid. The
/// poll bound comes from the charge model. Two scenes pin each
/// table's charge on its own: 101 calls alone (the open charge must
/// cover them), and the same calls beside a 2000-row foreign refused
/// shelf whose visits outweigh the open rows' whole charge (the
/// refused charge must cover it).
#[test]
fn seal_metered_one_credit_conversion_prepays_its_apply() {
    metered_one_credit_conversion(0);
    metered_one_credit_conversion(2000);
}

fn metered_one_credit_conversion(refused_shelf: usize) {
    let (mut scene, bootstrap, audit) = metered_seal_scene(101);
    if refused_shelf > 0 {
        // Clear foreign refused rows bar nothing, but the
        // conversion's refused selection still visits them.
        scene
            .adapter
            .populate_foreign_refused_rows_for_test(refused_shelf);
    }
    let image = (COOKIE, EXEC);
    let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
    assert!(rows > SCOPED_RECOVERY_SLICE, "past one slice: {rows}");
    let bound = scene.adapter.seal_charge_bound_for_test(image);
    let mut barrier = SealBarrierState::default();
    let units0 = scene.adapter.seal_scan_units_for_test();
    let mut polls = 0usize;
    let outcome = loop {
        assert!(
            polls < bound,
            "decides within the charge-model bound {bound}"
        );
        let visits = scene.adapter.barrier_row_visits_for_test();
        let units = scene.adapter.seal_scan_units_for_test();
        let applied = scene.adapter.seal_apply_visits_for_test();
        let mut budget = 1;
        let attempt = metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget);
        polls += 1;
        let visits = scene.adapter.barrier_row_visits_for_test() - visits;
        let units = scene.adapter.seal_scan_units_for_test() - units;
        match attempt {
            SealAttempt::Yielded => {
                assert_eq!(units, 1, "poll {polls}: one unit per yielded poll");
                assert!(visits <= 1, "poll {polls}: at most one row");
                assert_eq!(budget, 0, "poll {polls}: the slice is spent");
                assert_eq!(
                    scene.adapter.seal_apply_visits_for_test(),
                    applied,
                    "poll {polls}: nothing applies before the decision"
                );
            }
            SealAttempt::Decided(outcome) => {
                assert_eq!(visits, 0, "the deciding poll visits no row");
                assert_eq!(units, 0, "the deciding poll debits no scan unit");
                let apply = scene.adapter.seal_apply_visits_for_test() - applied;
                let prepaid = barrier.progress_for_test().expect("held scan").prepaid;
                assert!(apply > 0, "conversion visits its tables");
                assert!(
                    apply <= prepaid,
                    "application visits {apply} are covered by the prepay {prepaid}"
                );
                break outcome;
            }
        }
    };
    let success = outcome.expect("the metered conversion seals");
    assert_eq!(success.prefix.settled().len(), 101);
    let progress = barrier.progress_for_test().expect("held scan");
    assert_eq!(
        scene.adapter.seal_scan_units_for_test() - units0,
        rows + progress.identities + progress.prepaid,
        "rows + identities + prepay, each paid once"
    );
    assert!(
        polls > SCOPED_RECOVERY_SLICE,
        "one unit per poll across the table"
    );
    assert_eq!(
        scene.adapter.staged.open.counts(),
        scene.adapter.staged.open.recount_for_test()
    );
}

/// Twin: the same conversion with one unbounded poll decides at once
/// and pays the same units (the meter is the cost, not a pacing
/// artefact).
#[test]
fn seal_metered_unbounded_poll_pays_the_same_units() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(101);
    let mut barrier = SealBarrierState::default();
    let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
    let units0 = scene.adapter.seal_scan_units_for_test();
    let mut budget = usize::MAX;
    let SealAttempt::Decided(outcome) =
        metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget)
    else {
        panic!("an unbounded poll decides");
    };
    outcome.expect("seals");
    let progress = barrier.progress_for_test().expect("held scan");
    assert_eq!(
        scene.adapter.seal_scan_units_for_test() - units0,
        rows + progress.identities + progress.prepaid
    );
    assert_eq!(
        usize::MAX - budget,
        rows + progress.identities + progress.prepaid
    );
}

/// Finding 2, class twin: a no-op edit of each tracked seal input
/// drops both a partial and a completed scan (full rescan), while
/// the untouched control resumes (partial) or answers with zero
/// visits (completed). One row per tracked input.
#[test]
fn seal_scan_drops_on_every_tracked_input_edit() {
    type Edit = fn(&mut JournalAdapter);
    let edits: [(&str, Edit); 12] = [
        ("none", |_| {}),
        ("open", |a| {
            let k = *a.staged.open.keys().next().unwrap();
            drop(a.staged.open.get_mut(&k));
        }),
        ("refused", |a| {
            a.staged.refused.edit();
        }),
        ("image_keys", |a| {
            a.domains.image_keys.edit();
        }),
        ("claims", |a| {
            a.claim_store.claims.edit();
        }),
        ("keys", |a| {
            a.domains.keys.edit();
        }),
        ("tainted_images", |a| {
            a.taint.tainted_images.edit();
        }),
        ("taint_evidence", |a| {
            a.taint.taint_evidence.edit();
        }),
        ("taint_overflow", |a| {
            a.taint.taint_overflow.edit();
        }),
        ("sightings", |a| {
            a.domains.sightings.edit();
        }),
        ("voided_through", |a| {
            a.stream.voided_through.edit();
        }),
        ("void_wiped", |a| {
            a.voids.void_wiped.edit();
        }),
    ];
    for (name, edit) in edits {
        // Partial scan.
        let (mut scene, bootstrap, audit) = metered_seal_scene(101);
        let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
        let mut state = SealBarrierState::default();
        let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, 3);
        assert_eq!((check, visits), (BarrierCheck::Yielded, 3), "{name}");
        edit(&mut scene.adapter);
        let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
        assert_eq!(check, BarrierCheck::Clear, "{name}");
        let want = if name == "none" { rows - 3 } else { rows };
        assert_eq!(visits, want, "{name}: partial scan after the edit");
        // Completed scan.
        edit(&mut scene.adapter);
        let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
        assert_eq!(check, BarrierCheck::Clear, "{name}");
        let want = if name == "none" { 0 } else { rows };
        assert_eq!(visits, want, "{name}: completed scan after the edit");
    }
}
