
/// Bootstrap-arm diagnostics: every take-failure refusal variant maps to a
/// distinct slot named for itself, and likewise for every
/// re-verify refusal. The matches are exhaustive, so a new
/// variant fails to compile until it is placed and named.
#[test]
fn seal_bootstrap_arm_names_cover_every_variant() {
    use crate::attach::BirthObservationRefusal as Take;
    let takes = [
        Take::CurrentPartition,
        Take::StreamCut,
        Take::AbsenceHistory,
        Take::MarkerNotReady,
        Take::LatchTripped,
        Take::SpentExhausted,
        Take::CustodyLost,
        Take::AttachmentMismatch,
        Take::MarkerPublished,
        Take::RowUnreadable,
        Take::BindingMismatch,
        Take::GenerationMismatch,
        Take::AppearanceForeign,
        Take::AppearanceNotAdvanced,
        Take::AppearanceRejected,
        Take::NegativeFenceMismatch,
        Take::RetainedWitnessMismatch,
        Take::EpochDrift,
        Take::CaptureDrift,
        Take::WitnessStale,
        Take::TakeDeadline,
        Take::SessionBorrowed,
        Take::Stopped,
        Take::AuthorityExhausted,
        Take::CoverageFailed,
        Take::HooksMoved,
    ];
    assert_eq!(takes.len(), SealBootstrapCounts::TAKE_ARMS);
    let mut seen = [false; SealBootstrapCounts::TAKE_ARMS];
    for refusal in takes {
        let index = SealBootstrapCounts::take_index(refusal);
        assert!(
            index < SealBootstrapCounts::TAKE_ARMS,
            "{refusal:?} past its table"
        );
        assert!(!seen[index], "{refusal:?} collides on slot {index}");
        seen[index] = true;
        let name = SealBootstrapCounts::take_arm_name(index);
        match refusal {
            Take::CurrentPartition => assert_eq!((index, name), (0, Some("CurrentPartition"))),
            Take::StreamCut => assert_eq!((index, name), (1, Some("StreamCut"))),
            Take::AbsenceHistory => assert_eq!((index, name), (2, Some("AbsenceHistory"))),
            Take::MarkerNotReady => assert_eq!((index, name), (3, Some("MarkerNotReady"))),
            Take::LatchTripped => assert_eq!((index, name), (4, Some("LatchTripped"))),
            Take::SpentExhausted => assert_eq!((index, name), (5, Some("SpentExhausted"))),
            Take::CustodyLost => assert_eq!((index, name), (6, Some("CustodyLost"))),
            Take::AttachmentMismatch => {
                assert_eq!((index, name), (7, Some("AttachmentMismatch")))
            }
            Take::MarkerPublished => assert_eq!((index, name), (8, Some("MarkerPublished"))),
            Take::RowUnreadable => assert_eq!((index, name), (9, Some("RowUnreadable"))),
            Take::BindingMismatch => assert_eq!((index, name), (10, Some("BindingMismatch"))),
            Take::GenerationMismatch => {
                assert_eq!((index, name), (11, Some("GenerationMismatch")))
            }
            Take::AppearanceForeign => {
                assert_eq!((index, name), (12, Some("AppearanceForeign")))
            }
            Take::AppearanceNotAdvanced => {
                assert_eq!((index, name), (13, Some("AppearanceNotAdvanced")))
            }
            Take::AppearanceRejected => {
                assert_eq!((index, name), (14, Some("AppearanceRejected")))
            }
            Take::NegativeFenceMismatch => {
                assert_eq!((index, name), (15, Some("NegativeFenceMismatch")))
            }
            Take::RetainedWitnessMismatch => {
                assert_eq!((index, name), (16, Some("RetainedWitnessMismatch")))
            }
            Take::EpochDrift => assert_eq!((index, name), (17, Some("EpochDrift"))),
            Take::CaptureDrift => assert_eq!((index, name), (18, Some("CaptureDrift"))),
            Take::WitnessStale => assert_eq!((index, name), (19, Some("WitnessStale"))),
            Take::TakeDeadline => assert_eq!((index, name), (20, Some("TakeDeadline"))),
            Take::SessionBorrowed => {
                assert_eq!((index, name), (21, Some("SessionBorrowed")))
            }
            Take::Stopped => assert_eq!((index, name), (22, Some("Stopped"))),
            Take::AuthorityExhausted => {
                assert_eq!((index, name), (23, Some("AuthorityExhausted")))
            }
            Take::CoverageFailed => assert_eq!((index, name), (24, Some("CoverageFailed"))),
            Take::HooksMoved => assert_eq!((index, name), (25, Some("HooksMoved"))),
        }
    }
    assert!(
        seen.iter().all(|used| *used),
        "every take slot is named by a variant"
    );
    let reverifies = [
        BirthRefusal::ImageTainted,
        BirthRefusal::ImageUnknown,
        BirthRefusal::ClosureStale,
        BirthRefusal::NoveltyBroken,
        BirthRefusal::AbsenceUnproven,
        BirthRefusal::EvidenceMismatch,
        BirthRefusal::BelowVoidFence,
        BirthRefusal::AttachHistoryBroken,
    ];
    assert_eq!(reverifies.len(), SealBootstrapCounts::REVERIFY_ARMS);
    let mut seen = [false; SealBootstrapCounts::REVERIFY_ARMS];
    for refusal in reverifies {
        let index = SealBootstrapCounts::reverify_index(refusal);
        assert!(
            index < SealBootstrapCounts::REVERIFY_ARMS,
            "{refusal:?} past its table"
        );
        assert!(!seen[index], "{refusal:?} collides on slot {index}");
        seen[index] = true;
        let name = SealBootstrapCounts::reverify_arm_name(index);
        match refusal {
            BirthRefusal::ImageTainted => assert_eq!((index, name), (0, Some("ImageTainted"))),
            BirthRefusal::ImageUnknown => assert_eq!((index, name), (1, Some("ImageUnknown"))),
            BirthRefusal::ClosureStale => assert_eq!((index, name), (2, Some("ClosureStale"))),
            BirthRefusal::NoveltyBroken => {
                assert_eq!((index, name), (3, Some("NoveltyBroken")))
            }
            BirthRefusal::AbsenceUnproven => {
                assert_eq!((index, name), (4, Some("AbsenceUnproven")))
            }
            BirthRefusal::EvidenceMismatch => {
                assert_eq!((index, name), (5, Some("EvidenceMismatch")))
            }
            BirthRefusal::BelowVoidFence => {
                assert_eq!((index, name), (6, Some("BelowVoidFence")))
            }
            BirthRefusal::AttachHistoryBroken => {
                assert_eq!((index, name), (7, Some("AttachHistoryBroken")))
            }
        }
    }
    assert!(
        seen.iter().all(|used| *used),
        "every re-verify slot is named by a variant"
    );
    assert_eq!(SealBootstrapCounts::take_arm_name(999), None);
    assert_eq!(SealBootstrapCounts::reverify_arm_name(999), None);
}

/// Bootstrap-arm diagnostics: a failed fresh-evidence take counts its own
/// refusal slot and nothing else. The seal outcome is unchanged
/// (bootstrap mismatch, nothing voided).
#[test]
fn seal_bootstrap_take_failure_counts_its_refusal() {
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
        crate::attach::BirthObservationRefusal::RowUnreadable,
        crate::attach::BirthObservationRefusal::BindingMismatch,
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
        let counts = scene.adapter.seal_bootstrap_diagnosis();
        let index = SealBootstrapCounts::take_index(refusal);
        assert_eq!(counts.take_failed[index], 1, "{refusal:?} counts its slot");
        assert_eq!(counts.take_failed_total(), 1);
        assert_eq!(counts.reverify_failed_total(), 0);
        assert_eq!(counts.covers_failed, 0);
        assert_eq!(counts.pin_failed, 0);
        assert_eq!(counts.other_failed, 0);
    }
}

/// Bootstrap-arm diagnostics: a failed birth re-verification counts its
/// own refusal slot and nothing else. The seal outcome is
/// unchanged (bootstrap mismatch).
#[test]
fn seal_bootstrap_reverify_failure_counts_its_refusal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Evidence mismatch: fresh evidence names another image.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let foreign =
        SessionBirthEvidence::scripted((COOKIE + 9, EXEC), 0, 0, scene.closure_generation(), 1);
    let failure = scene
        .seal_explicit(&audit, &bootstrap, frontier, foreign)
        .expect_err("foreign evidence refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    let index = SealBootstrapCounts::reverify_index(BirthRefusal::EvidenceMismatch);
    assert_eq!(counts.reverify_failed[index], 1);
    assert_eq!(counts.reverify_failed_total(), 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);
    assert_eq!(counts.other_failed, 0);

    // Unknown image: the key attested but nothing ever sighted it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene.seal(&bootstrap).expect_err("unsighted image refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    let index = SealBootstrapCounts::reverify_index(BirthRefusal::ImageUnknown);
    assert_eq!(counts.reverify_failed[index], 1);
    assert_eq!(counts.reverify_failed_total(), 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);
    assert_eq!(counts.other_failed, 0);
}

/// Bootstrap-arm diagnostics: the covers, pin and residual bootstrap arms
/// count their own buckets and nothing else. The seal outcomes
/// are unchanged (bootstrap mismatch throughout).
#[test]
fn seal_bootstrap_covers_pin_other_count_their_arms() {
    // Covers: claimed staged history sits at the birth cut, so the
    // birth would certify history it excludes.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let cut = scene.adapter.consumed_frontier().0;
    let birth = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        cut,
        scene.closure_generation(),
    );
    let failure = scene.seal(&birth).expect_err("uncovered history refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.covers_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.pin_failed, 0);
    assert_eq!(counts.other_failed, 0);

    // Pin: a moved birth for the same key-era refuses on the pin
    // alone (another image's record lands first, so both cuts
    // verify as exec-novel).
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let anchor = begin_bytes(1, 1, create, 0);
    let mut foreign = ordinary_for(&anchor, 0);
    foreign.slot = 99;
    foreign.image = ImageIdentity {
        task_cookie: COOKIE + 3,
        exec_id: EXEC,
    };
    foreign.target_function = function_id("C_GetInfo");
    scene.ingest_ordinary(foreign);
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let first = scene.bootstrap(proof, 0);
    scene.seal(&first).expect("first seal pins the birth");
    let moved = scene.bootstrap(proof, 1);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &moved,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&moved),
        )
        .expect_err("moved birth refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.pin_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.other_failed, 0);

    // Other (era): the proof carries a non-live era.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let era_proof = JournalDomainProof {
        key: proof.key,
        era: proof.era + 1,
    };
    let receipt = BootstrapReceipt::scripted(
        era_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let failure = scene.seal(&receipt).expect_err("wrong era refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.other_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);

    // Other (missing key): no key attested for the proof.
    let mut scene = Scene::new(image_default());
    let missing = JournalDomainKey {
        domain_tag: 9999,
        caller: 9999,
        cookie: COOKIE + 9,
        exec: EXEC + 9,
        router: 9999,
        incarnation: 0,
    };
    let receipt = BootstrapReceipt::scripted(
        JournalDomainProof {
            key: missing,
            era: 0,
        },
        BirthKind::AttachObserved,
        0,
        scene.closure_generation(),
    );
    let failure = scene.seal(&receipt).expect_err("missing key refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.other_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);

    // Other (cut above frontier): the birth cut runs past the
    // seal frontier (one sighting, no staged history).
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let anchor = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&anchor, 0);
    seen.slot = 99;
    scene.ingest_ordinary(seen);
    let receipt = BootstrapReceipt::scripted(
        proof,
        BirthKind::AttachObserved,
        99,
        scene.closure_generation(),
    );
    let failure = scene.seal(&receipt).expect_err("cut past frontier refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let counts = scene.adapter.seal_bootstrap_diagnosis();
    assert_eq!(counts.other_failed, 1);
    assert_eq!(counts.take_failed_total(), 0);
    assert_eq!(counts.reverify_failed_total(), 0);
    assert_eq!(counts.covers_failed, 0);
    assert_eq!(counts.pin_failed, 0);
}

/// Seal-stage diagnostics: every gate counts its own bucket.
/// Unit coverage for the counter method (all 21 gates); the
/// production-path tests below pin counting through real seals.
#[test]
fn seal_stage_note_covers_every_gate() {
    let mut scene = Scene::new(image_default());
    for gate in [
        SealStageGate::DomainTainted,
        SealStageGate::ImageTainted,
        SealStageGate::DrainMismatch,
        SealStageGate::DomainEnded,
        SealStageGate::ClosureStale,
        SealStageGate::FrontierRegression,
        SealStageGate::BelowFence,
        SealStageGate::UnboundStaging,
        SealStageGate::AttributionPending,
        SealStageGate::ClaimUnmatched,
        SealStageGate::FreshBirthNoHistory,
        SealStageGate::FloorsPastFrontier,
        SealStageGate::AbandonReturnPending,
        SealStageGate::RefusedReturnPending,
        SealStageGate::H3Pending,
        SealStageGate::ModelRefused,
        SealStageGate::Success,
        SealStageGate::Stopped,
        SealStageGate::AdapterInvalidated,
        SealStageGate::ResourceUnavailable,
        SealStageGate::CutExhausted,
    ] {
        scene.adapter.note_seal_stage(gate);
    }
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.domain_tainted, 1, "domain_tainted counts");
    assert_eq!(counts.image_tainted, 1, "image_tainted counts");
    assert_eq!(counts.drain_mismatch, 1, "drain_mismatch counts");
    assert_eq!(counts.domain_ended, 1, "domain_ended counts");
    assert_eq!(counts.closure_stale, 1, "closure_stale counts");
    assert_eq!(counts.frontier_regression, 1, "frontier_regression counts");
    assert_eq!(counts.below_fence, 1, "below_fence counts");
    assert_eq!(counts.unbound_staging, 1, "unbound_staging counts");
    assert_eq!(counts.attribution_pending, 1, "attribution_pending counts");
    assert_eq!(counts.claim_unmatched, 1, "claim_unmatched counts");
    assert_eq!(
        counts.fresh_birth_no_history, 1,
        "fresh_birth_no_history counts"
    );
    assert_eq!(
        counts.floors_past_frontier, 1,
        "floors_past_frontier counts"
    );
    assert_eq!(
        counts.abandon_return_pending, 1,
        "abandon_return_pending counts"
    );
    assert_eq!(
        counts.refused_return_pending, 1,
        "refused_return_pending counts"
    );
    assert_eq!(counts.h3_pending, 1, "h3_pending counts");
    assert_eq!(counts.model_refused, 1, "model_refused counts");
    assert_eq!(counts.success, 1, "success counts");
    assert_eq!(counts.stopped, 1, "stopped counts");
    assert_eq!(counts.adapter_invalidated, 1, "adapter_invalidated counts");
    assert_eq!(
        counts.resource_unavailable, 1,
        "resource_unavailable counts"
    );
    assert_eq!(counts.cut_exhausted, 1, "cut_exhausted counts");
}

/// Seal-stage diagnostics through real seals: a refused key
/// counts domain_tainted, a clean seal counts success, and the
/// staging gauges report current open/refused/claims. Seal
/// outcomes are unchanged.
#[test]
fn seal_stage_tainted_and_success_count_through_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let create = function_id("C_CreateObject");
    // Success: clean history seals.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("clean history seals");
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.success, 1, "clean seal counts success");
    assert_eq!(counts.domain_tainted, 0);
    // DomainTainted: the same key refused counts its gate.
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("key held")
        .refused = true;
    let failure = scene.seal(&bootstrap).expect_err("refused key refuses");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.success, 1, "success stays");
    assert_eq!(counts.domain_tainted, 1, "refused key counts tainted");
    // Gauges: open/refused/claims reflect retained staging.
    assert_eq!(
        counts.open_staged,
        scene.adapter.staged.open.len() as u64,
        "open gauge matches"
    );
    assert_eq!(
        counts.refused_staged,
        scene.adapter.staged.refused.len() as u64,
        "refused gauge matches"
    );
    assert_eq!(
        counts.claims_held, scene.adapter.claim_store.claim_counts as u64,
        "claims gauge matches"
    );
}

/// Seal-stage counter profile: exactly `gate` counted once, every
/// other gate zero (gauges excluded: they report live staging).
/// A deleted note site fails here; a double-count fails here too.
fn assert_stage_profile(counts: &SealStageCounts, gate: SealStageGate) {
    let profile = [
        (SealStageGate::DomainTainted, counts.domain_tainted),
        (SealStageGate::ImageTainted, counts.image_tainted),
        (SealStageGate::DrainMismatch, counts.drain_mismatch),
        (SealStageGate::DomainEnded, counts.domain_ended),
        (SealStageGate::ClosureStale, counts.closure_stale),
        (
            SealStageGate::FrontierRegression,
            counts.frontier_regression,
        ),
        (SealStageGate::BelowFence, counts.below_fence),
        (SealStageGate::UnboundStaging, counts.unbound_staging),
        (
            SealStageGate::AttributionPending,
            counts.attribution_pending,
        ),
        (SealStageGate::ClaimUnmatched, counts.claim_unmatched),
        (
            SealStageGate::FreshBirthNoHistory,
            counts.fresh_birth_no_history,
        ),
        (
            SealStageGate::FloorsPastFrontier,
            counts.floors_past_frontier,
        ),
        (
            SealStageGate::AbandonReturnPending,
            counts.abandon_return_pending,
        ),
        (
            SealStageGate::RefusedReturnPending,
            counts.refused_return_pending,
        ),
        (SealStageGate::H3Pending, counts.h3_pending),
        (SealStageGate::ModelRefused, counts.model_refused),
        (SealStageGate::Success, counts.success),
        (SealStageGate::Stopped, counts.stopped),
        (
            SealStageGate::AdapterInvalidated,
            counts.adapter_invalidated,
        ),
        (
            SealStageGate::ResourceUnavailable,
            counts.resource_unavailable,
        ),
        (SealStageGate::CutExhausted, counts.cut_exhausted),
    ];
    for (candidate, count) in profile {
        assert_eq!(count, u64::from(candidate == gate), "{candidate:?} profile");
    }
}

/// Seal-stage diagnostics through a real seal: staged entries of an
/// unknown process barrier the seal, which waits `UnboundStaging` and
/// counts exactly that gate. No awaited terminal exists under
/// unbound staging, so the frame keeps retrying (the void sheds
/// the barrier).
#[test]
fn seal_stage_unbound_staging_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let strange = begin_bytes_image(2, 1, create, 0, (NAMELESS, EXEC));
    scene.ingest(&strange);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unknown staged entries barrier");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::UnboundStaging,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "no terminal waits past unbound staging"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::UnboundStaging,
    );
}

/// Seal-stage diagnostics through real seals: an unclaimed staged
/// call waits `AttributionPending` and counts exactly that gate;
/// its admission then lets the same seal convert (the healthy
/// twin), counting success. The unclaimed call is itself an
/// awaited terminal, so this shape advanced as future input even
/// before the wait-half change (which the abandon/floors frame
/// seam tests pin with no terminal waiting). No frame seam test
/// stages this wait: the frame fixture admits and claims every
/// staged call, so unclaimed shaping stays at this layer.
#[test]
fn seal_stage_attribution_pending_counts_through_seal() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unclaimed staged call waits");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::AttributionPending,
        "the wait names its gate"
    );
    assert!(
        scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "the unclaimed call is itself the awaited terminal"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::AttributionPending,
    );
    scene.attest();
    scene.seal(&bootstrap).expect("claimed calls seal");
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::AttributionPending, 1),
            (SealStageGate::Success, 1),
        ],
    );
}

/// Seal-stage diagnostics through a real seal: a resumption that
/// names the void fence with no new staged history waits
/// `FreshBirthNoHistory` and counts exactly that gate; genuinely
/// new history above the fence recovers (the healthy twin).
#[test]
fn seal_stage_fresh_birth_no_history_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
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
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.stream.consumed_through;
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let waiting = scene
        .seal_at(&resume, 8)
        .expect_err("empty resumption waits for history");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::FreshBirthNoHistory,
        "the wait names its gate"
    );
    // The voiding seal above counted no stage gate (audit voids
    // stay in void telemetry), so the profile holds exactly.
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::FreshBirthNoHistory,
    );
    // Genuinely new staged history above the fence recovers. The
    // void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.seal_at(&resume, 8).expect("new history recovers");
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::FreshBirthNoHistory, 1),
            (SealStageGate::Success, 1),
        ],
    );
}

/// Seal-stage diagnostics through real seals: the first seal pins
/// the birth, a repeat at the unchanged frontier waits
/// `FloorsPastFrontier` (never succeeding vacuously) and counts
/// exactly that gate, and new history re-seals under the same
/// pinned birth (the healthy twin).
#[test]
fn seal_stage_floors_past_frontier_counts_through_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    let counts = scene.adapter.seal_stage_diagnosis();
    assert_eq!(counts.success, 1, "first seal counts success");
    let repeat = scene.seal(&bootstrap).expect_err("repeat waits");
    assert_eq!(repeat.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::FloorsPastFrontier,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "no terminal waits past converted history"
    );
    assert_stage_profile_after(
        &scene.adapter.seal_stage_diagnosis(),
        &[
            (SealStageGate::Success, 1),
            (SealStageGate::FloorsPastFrontier, 1),
        ],
    );
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.seal(&bootstrap).expect("new history re-seals");
}

/// Seal-stage counter profile over several seals: exactly the
/// named gates counted, every other gate zero.
fn assert_stage_profile_after(counts: &SealStageCounts, expected: &[(SealStageGate, u64)]) {
    let profile = [
        (SealStageGate::DomainTainted, counts.domain_tainted),
        (SealStageGate::ImageTainted, counts.image_tainted),
        (SealStageGate::DrainMismatch, counts.drain_mismatch),
        (SealStageGate::DomainEnded, counts.domain_ended),
        (SealStageGate::ClosureStale, counts.closure_stale),
        (
            SealStageGate::FrontierRegression,
            counts.frontier_regression,
        ),
        (SealStageGate::BelowFence, counts.below_fence),
        (SealStageGate::UnboundStaging, counts.unbound_staging),
        (
            SealStageGate::AttributionPending,
            counts.attribution_pending,
        ),
        (SealStageGate::ClaimUnmatched, counts.claim_unmatched),
        (
            SealStageGate::FreshBirthNoHistory,
            counts.fresh_birth_no_history,
        ),
        (
            SealStageGate::FloorsPastFrontier,
            counts.floors_past_frontier,
        ),
        (
            SealStageGate::AbandonReturnPending,
            counts.abandon_return_pending,
        ),
        (
            SealStageGate::RefusedReturnPending,
            counts.refused_return_pending,
        ),
        (SealStageGate::H3Pending, counts.h3_pending),
        (SealStageGate::ModelRefused, counts.model_refused),
        (SealStageGate::Success, counts.success),
        (SealStageGate::Stopped, counts.stopped),
        (
            SealStageGate::AdapterInvalidated,
            counts.adapter_invalidated,
        ),
        (
            SealStageGate::ResourceUnavailable,
            counts.resource_unavailable,
        ),
        (SealStageGate::CutExhausted, counts.cut_exhausted),
    ];
    for (candidate, count) in profile {
        let want = expected
            .iter()
            .find(|(gate, _)| *gate == candidate)
            .map(|(_, count)| *count)
            .unwrap_or(0);
        assert_eq!(count, want, "{candidate:?} profile");
    }
}

/// Seal-stage diagnostics through a real seal: a bounded
/// abandonment without its corroborating return waits
/// `AbandonReturnPending` and counts exactly that gate; staged
/// inputs are kept for the later corroborated seal.
#[test]
fn seal_stage_abandon_return_pending_counts_through_seal() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    // A pending return never corroborates.
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, rv_pending())),
        JournalDisposition::OrdinaryCounted
    );
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        (COOKIE, EXEC),
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("uncorroborated bound waits");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        SealWait::AbandonReturnPending,
        "the wait names its gate"
    );
    assert!(
        !scene
            .adapter
            .awaits_future_terminal(&bootstrap, scene.adapter.consumed_frontier()),
        "the corroborating return is input, not a terminal"
    );
    assert_stage_profile(
        &scene.adapter.seal_stage_diagnosis(),
        SealStageGate::AbandonReturnPending,
    );
}
