
/// Absorb-twin for the reseed flow: an absorbable fault ends nothing,
/// so no rebirth triggers. The live binding rebinds its same key
/// (never a spurious fresh incarnation), the absorb is counted, and
/// no void advances the cut.
#[test]
fn key_operation_absorbable_fault_rebinds_live_key_without_minting() {
    let mut scene = JointScene::new();
    let call = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    let admitted = admit_call_input(&mut scene, &call);
    let proof = scene.adapter.attest_key(&admitted).expect("call attests");
    ingest_call(&mut scene, &call, admitted.h0_ordinal());
    let voids_before = scene.adapter.joint_void_diagnosis();
    scene
        .seal_with_fault(7, 8)
        .expect("the absorbed seal proceeds");
    let voids_after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        voids_after.audit_fault_absorbed_reread,
        voids_before.audit_fault_absorbed_reread + 1,
        "the post-collection move absorbs as a reread"
    );
    assert_eq!(
        voids_after.void_audit, voids_before.void_audit,
        "absorbing voids nothing"
    );
    let readmit = scene.fixture.admit_function("C_CreateObject");
    let rebind = scene
        .adapter
        .attest_key(&readmit)
        .expect("the live binding rebinds");
    assert_eq!(
        rebind, proof,
        "no ending mints no incarnation for a live binding"
    );
}

/// Absorb-twin for quarantine-end: quarantine needs a fence, so an
/// absorbable fault neither ends it nor lifts it. The tainted image
/// keeps refusing with its typed refusal, the absorb is counted, and
/// other images bind fine.
#[test]
fn key_operation_absorbable_fault_keeps_quarantine_typed() {
    let mut scene = JointScene::new();
    scene.adapter.taint_image_for_test((COOKIE, EXEC));
    assert!(scene.adapter.image_tainted_for_test((COOKIE, EXEC)));
    let voids_before = scene.adapter.joint_void_diagnosis();
    let refused = scene.seal_with_fault(7, 8);
    let voids_after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        voids_after.audit_fault_absorbed_reread,
        voids_before.audit_fault_absorbed_reread + 1,
        "the post-collection move absorbs as a reread"
    );
    assert_eq!(
        refused.expect_err("the tainted seal refuses").gap,
        JournalGap::ImageTainted,
        "the tainted image fails the seal closed after the absorb"
    );
    let admitted = scene.fixture.admit_function("C_CreateObject");
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(crate::semantics_objects::journal::AttestationRefusal::ImageTainted),
        "the taint refuses without a fence to end it"
    );
    assert!(
        scene.adapter.image_tainted_for_test((COOKIE, EXEC)),
        "no fence lifts no taint"
    );
    let mut foreign = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    });
    scene
        .adapter
        .attest_key(&foreign.admit_function("C_CreateObject"))
        .expect("another image binds through the absorb");
}

/// Absorb-twin for doom delivery: with an absorbable fault the staged
/// doom still lands on the same seal (typed doom gap, no fence), and
/// the fenceless doom failure delivers to the Joint feed, which
/// degrades or falls back instead of stalling on the wait.
#[test]
fn key_operation_absorbable_fault_with_staged_doom_delivers_typed() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut fresh = GuardedScene::new();
    let bootstrap = fresh.scene.bootstrap();
    let joint_key = fresh.key(1);
    assert!(
        fresh
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = fresh.register(1);
    let (facts, position) =
        fresh.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    fresh.observe(&joint_key, position, facts);
    fresh
        .registry
        .publish_with_ledger(fresh.scene.adapter.ledger_mut());
    let doom_get = ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0);
    let admitted = admit_call_input(&mut fresh.scene, &doom_get);
    fresh
        .scene
        .adapter
        .attest_key(&admitted)
        .expect("doom admission attests");
    let doom_begin = fresh
        .scene
        .paired_begins
        .remove(&admitted.h0_ordinal())
        .expect("paired BEGIN");
    fresh.scene.ingest(&doom_begin);
    fresh
        .scene
        .ingest_ordinary(ordinary_for(&doom_begin, CkRv::SESSION_HANDLE_INVALID.0));
    let record =
        decode_journal_record(&doom_begin, &fresh.scene.descriptors).expect("paired BEGIN decodes");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) = record else {
        panic!("BEGIN input")
    };
    let abandon = abandon_bytes(
        fresh.scene.thread,
        native.sequence(),
        JOURNAL_REASON_EXEC_EXIT,
        (COOKIE, EXEC),
    );
    assert_eq!(
        fresh.scene.ingest(&abandon),
        JournalDisposition::AbandonStaged
    );
    let voids_before = fresh.scene.adapter.joint_void_diagnosis();
    let waited = fresh.scene.seal_with_fault(7, 8);
    let voids_after = fresh.scene.adapter.joint_void_diagnosis();
    assert_eq!(
        voids_after.audit_fault_absorbed_reread,
        voids_before.audit_fault_absorbed_reread + 1,
        "the post-collection move absorbs as a reread"
    );
    assert_eq!(
        voids_after.void_audit, voids_before.void_audit,
        "absorbing voids nothing"
    );
    // The claimed abandonment dooms on the first seal: absorb, then doom.
    let doom = waited.expect_err("the fault seal dooms");
    assert_eq!(
        doom.gap,
        JournalGap::DomainTainted,
        "the staged doom lands typed and fenceless"
    );
    assert!(doom.fence.is_none(), "no void fenced the doom");
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = fresh.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &doom,
        &mut h3,
        &fresh.scene.model,
        fresh.scene.adapter.ledger_mut(),
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the fenceless doom degrades or falls the feed back: {outcome:?}"
    );
}

/// Absorb dedupe twin: two distinct fault moves count exactly twice —
/// the first observation as a reread, the advanced move against the
/// stale audit as a chain — and void nothing.
#[test]
fn key_operation_absorbable_fault_counts_distinct_moves_reread_then_chain() {
    let mut scene = JointScene::new();
    let call = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    let admitted = admit_call_input(&mut scene, &call);
    scene.adapter.attest_key(&admitted).expect("call attests");
    ingest_call(&mut scene, &call, admitted.h0_ordinal());
    let voids_before = scene.adapter.joint_void_diagnosis();
    scene.seal_with_fault(7, 8).expect("the first move absorbs");
    let voids_mid = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        voids_mid.audit_fault_absorbed_reread,
        voids_before.audit_fault_absorbed_reread + 1,
        "the first observation counts a reread"
    );
    assert_eq!(
        voids_mid.audit_fault_absorbed_chain, voids_before.audit_fault_absorbed_chain,
        "no chain yet"
    );
    let waited = scene.seal_with_fault(7, 9);
    assert_eq!(
        waited.expect_err("the advanced move absorbs").gap,
        JournalGap::BoundNotReady,
        "nothing left to convert waits"
    );
    let voids_after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        voids_after.audit_fault_absorbed_reread, voids_mid.audit_fault_absorbed_reread,
        "no second reread"
    );
    assert_eq!(
        voids_after.audit_fault_absorbed_chain,
        voids_mid.audit_fault_absorbed_chain + 1,
        "the advanced move against the stale audit counts a chain"
    );
    assert_eq!(
        voids_after.void_audit, voids_before.void_audit,
        "absorbing voids nothing"
    );
}
// None/Some object-observations section pairs for real-validator checks.
//
// Each test renders sections through the production
// `object_observations_json` (versions content-selected exactly as in
// production) and checks them into `tests/fixtures/nullable-pairs/`.
// The Python nullable-pairs suite validates every section against its
// versioned schema with a real JSON Schema 2020-12 validator.
// Fixtures are blessed with `BLESS=1`.

fn oo_check_pair(name: &str, value: &serde_json::Value) {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nullable-pairs");
    let path = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(value).expect("pair serializes") + "\n";
    if std::env::var("BLESS").is_ok() {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        std::fs::write(&path, &text).expect("write fixture");
    } else {
        let committed =
            std::fs::read_to_string(&path).expect("committed fixture exists; BLESS=1 to create");
        assert_eq!(
            committed, text,
            "fixture drift for {name}; re-bless with BLESS=1"
        );
    }
}

fn oo_field_none() -> crate::key_operation_projection::MetadataField {
    crate::key_operation_projection::MetadataField {
        status: "unknown",
        scalar: None,
        curve: None,
        source: None,
        reason: None,
    }
}

fn oo_block_none() -> crate::key_operation_projection::MetadataBlock {
    use crate::key_operation_projection::MetadataBlock;
    MetadataBlock {
        class: oo_field_none(),
        key_type: oo_field_none(),
        token: oo_field_none(),
        value_len: oo_field_none(),
        modulus_bits: oo_field_none(),
        ec_params: oo_field_none(),
        parameter_set: oo_field_none(),
    }
}

fn oo_queries_none() -> crate::key_operation_projection::QueriesBlock {
    crate::key_operation_projection::QueriesBlock {
        class: "not_queried",
        key_type: "not_queried",
        token: "not_queried",
        value_len: "not_queried",
        modulus_bits: "not_queried",
        ec_params: "not_queried",
        parameter_set: "not_queried",
    }
}

fn oo_object_none() -> crate::key_operation_projection::ObjectRow {
    crate::key_operation_projection::ObjectRow {
        object: 0,
        session: 7,
        origin: "first_observed",
        creation: None,
        birth: None,
        lifetime: "live",
        lifetime_reason: None,
        attribution: "valid",
        attribution_reason: None,
        requested: oo_block_none(),
        established: oo_block_none(),
        queries: oo_queries_none(),
        label: None,
        successful_references: 0,
        successful_key_references: 0,
        accessing_sessions: 0,
        creation_truncated: false,
    }
}

fn oo_key_none(instance: &str) -> crate::key_operation_projection::KeyAggRow {
    crate::key_operation_projection::KeyAggRow {
        instance: instance.to_string(),
        object: 0,
        category: "sign",
        role: "key",
        metadata_at_use: "rsa_2048",
        unit: "operations",
        started: 0,
        completed: 0,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        key_join_lost: 0,
        inferred: None,
        type_established: false,
    }
}

fn oo_budgets() -> crate::key_operation_projection::ObsBudgets {
    crate::key_operation_projection::ObsBudgets {
        key_limit: 65536,
        key_occupied: 1,
        key_refused: 0,
        object_limit: 65536,
        object_occupied: 1,
        object_refused: 0,
        unknown_occupied: 0,
        encoded_bytes: 128,
    }
}

fn oo_observations_none() -> crate::key_operation_projection::ObjectObservations {
    use crate::key_operation_projection::{ObjectObservations, ObsStatus};
    ObjectObservations {
        revision: 1,
        status: ObsStatus::Populated,
        reason: "none",
        sessions: vec![crate::key_operation_projection::SessionRow {
            session: 7,
            origin: "opened",
            status: "live",
        }],
        objects: vec![oo_object_none()],
        key_operations: vec![oo_key_none("i0")],
        unknown_key_operations: vec![],
        unattributed: vec![],
        gaps: vec![],
        gaps_suppressed: 0,
        budgets: oo_budgets(),
    }
}

fn oo_assert_version(observations: &crate::key_operation_projection::ObjectObservations, want: u8) {
    assert_eq!(
        crate::key_operation_projection::observations_version(observations),
        want,
        "content selects the intended section version"
    );
}

#[test]
fn oo_v1_none_pair() {
    let observations = oo_observations_none();
    oo_assert_version(&observations, 1);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["requested"]["token"]["value"].is_null());
    oo_check_pair("oo-v1-none", &section);
}

// Some-arm enrichments that select no version above v1: a plain
// RSA label, a non-KEM creation, valued reasons and a valued token
// scalar. Every version's some arm is its none trigger plus these,
// so the some arms share one maximal shape per version.
fn oo_enrich_some(observations: &mut crate::key_operation_projection::ObjectObservations) {
    observations.objects[0].label = Some("rsa_2048");
    observations.objects[0].creation = Some("generate_pair");
    observations.objects[0].birth = Some((3, 4));
    observations.objects[0].lifetime_reason = Some("session_closed");
    observations.objects[0].attribution_reason = Some("session_closed");
    observations.objects[0].requested.token.scalar = Some(1);
    observations.objects[0].requested.token.status = "value";
}

#[test]
fn oo_v1_some_pair() {
    let mut observations = oo_observations_none();
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 1);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["label"].is_string());
    assert_eq!(section["objects"][0]["creation"], "generate_pair");
    oo_check_pair("oo-v1-some", &section);
}

#[test]
fn oo_v2_none_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].role = "encapsulation_key";
    oo_assert_version(&observations, 2);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    oo_check_pair("oo-v2-none", &section);
}

#[test]
fn oo_v2_some_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].role = "encapsulation_key";
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 2);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["label"].is_string());
    oo_check_pair("oo-v2-some", &section);
}

#[test]
fn oo_v3_none_pair() {
    let mut observations = oo_observations_none();
    observations.unattributed = vec![crate::key_operation_projection::UnattributedRow {
        reason: "started_before_attach",
        count: 2,
    }];
    oo_assert_version(&observations, 3);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    oo_check_pair("oo-v3-none", &section);
}

#[test]
fn oo_v3_some_pair() {
    let mut observations = oo_observations_none();
    observations.unattributed = vec![crate::key_operation_projection::UnattributedRow {
        reason: "started_before_attach",
        count: 2,
    }];
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 3);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["label"].is_string());
    oo_check_pair("oo-v3-some", &section);
}

#[test]
fn oo_v4_none_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].metadata_at_use = "unknown";
    oo_assert_version(&observations, 4);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    oo_check_pair("oo-v4-none", &section);
}

#[test]
fn oo_v4_some_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].metadata_at_use = "unknown";
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 4);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["label"].is_string());
    oo_check_pair("oo-v4-some", &section);
}

#[test]
fn oo_v5_none_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].metadata_at_use = "ml_kem_768";
    oo_assert_version(&observations, 5);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    oo_check_pair("oo-v5-none", &section);
}

#[test]
fn oo_v5_some_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].metadata_at_use = "ml_kem_768";
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 5);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["label"].is_string());
    oo_check_pair("oo-v5-some", &section);
}

#[test]
fn oo_v6_none_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].metadata_at_use = "x25519";
    oo_assert_version(&observations, 6);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    oo_check_pair("oo-v6-none", &section);
}

#[test]
fn oo_v6_some_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].metadata_at_use = "x25519";
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 6);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["objects"][0]["label"].is_string());
    oo_check_pair("oo-v6-some", &section);
}

fn oo_inferred_none() -> crate::semantics_key_use::RowInference {
    use crate::semantics_key_use::{FamilyState, InferredStatus, RowInference, SizeState};
    RowInference {
        family: FamilyState {
            status: InferredStatus::Inferred,
            value: None,
            completions: 0,
            value_completions: 0,
            conflict_value: None,
            conflict_completions: 0,
            further: 0,
            reason: None,
            further_seen: 0,
        },
        size: SizeState {
            status: InferredStatus::Unknown,
            detail: None,
            completions: 0,
            conflict_detail: None,
            further: 0,
            reason: None,
            further_seen: Vec::new(),
            rsa_further_seen: [0; crate::semantics_key_use::RSA_FURTHER_WORDS],
            wrapped_further_seen: None,
        },
    }
}

#[test]
fn oo_v7_none_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].inferred = Some(oo_inferred_none());
    // A second row carries a nonstandard RSA detail so every optional
    // size_detail key is absent somewhere.
    let mut second = oo_key_none("i1");
    second.inferred = Some(crate::semantics_key_use::RowInference {
        family: crate::semantics_key_use::FamilyState {
            status: crate::semantics_key_use::InferredStatus::Inferred,
            value: None,
            completions: 1,
            value_completions: 0,
            conflict_value: None,
            conflict_completions: 0,
            further: 0,
            reason: None,
            further_seen: 0,
        },
        size: crate::semantics_key_use::SizeState {
            status: crate::semantics_key_use::InferredStatus::Inferred,
            detail: Some((
                crate::keymeta::SizeDetail::Ec {
                    curve: None,
                    octets: 64,
                },
                crate::keymeta::EvidenceTag::SignOutput,
            )),
            completions: 1,
            conflict_detail: Some((
                crate::keymeta::SizeDetail::Rsa {
                    size_class: None,
                    modulus_bytes: 77,
                },
                crate::keymeta::EvidenceTag::SignOutput,
            )),
            further: 0,
            reason: None,
            further_seen: Vec::new(),
            rsa_further_seen: [0; crate::semantics_key_use::RSA_FURTHER_WORDS],
            wrapped_further_seen: None,
        },
    });
    observations.key_operations.push(second);
    oo_assert_version(&observations, 7);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["key_operations"][0]["inferred_family"]["value"].is_null());
    assert!(section["key_operations"][0]["inferred_size"]["detail"].is_null());
    oo_check_pair("oo-v7-none", &section);
}

#[test]
fn oo_v7_some_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].inferred = Some(oo_inferred_some());
    oo_enrich_some(&mut observations);
    oo_assert_version(&observations, 7);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["key_operations"][0]["inferred_family"]["value"].is_string());
    assert!(section["objects"][0]["label"].is_string());
    oo_check_pair("oo-v7-some", &section);
}

#[test]
fn oo_v9_none_pair() {
    let mut observations = oo_observations_none();
    observations.key_operations[0].inferred = Some(oo_inferred_none());
    observations.unknown_key_operations = vec![crate::key_operation_projection::UnknownAggRow {
        category: "sign",
        reason: "metadata_unknown",
        unit: "operations",
        completed: 1,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        mechanisms: vec![crate::key_operation_projection::UnknownMechCount {
            mechanism: 0x1087,
            terminals: 1,
        }],
    }];
    oo_assert_version(&observations, 9);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["key_operations"][0]["inferred_size"]["detail"].is_null());
    oo_check_pair("oo-v9-none", &section);
}

fn oo_inferred_some() -> crate::semantics_key_use::RowInference {
    use crate::keymeta::{EvidenceTag, KeyFamily, SizeDetail};
    use crate::semantics_key_use::{FamilyState, InferredStatus, RowInference, SizeState};
    RowInference {
        family: FamilyState {
            status: InferredStatus::Conflicting,
            value: Some(KeyFamily::Rsa),
            completions: 3,
            value_completions: 2,
            conflict_value: Some(KeyFamily::Ec),
            conflict_completions: 1,
            further: 2,
            reason: None,
            further_seen: 0,
        },
        size: SizeState {
            status: InferredStatus::Inferred,
            detail: Some((
                SizeDetail::Rsa {
                    size_class: Some(2048),
                    modulus_bytes: 256,
                },
                EvidenceTag::SignOutput,
            )),
            completions: 3,
            conflict_detail: Some((
                SizeDetail::Ec {
                    curve: Some("p256"),
                    octets: 64,
                },
                EvidenceTag::SignOutput,
            )),
            further: 1,
            reason: None,
            further_seen: Vec::new(),
            rsa_further_seen: [0; crate::semantics_key_use::RSA_FURTHER_WORDS],
            wrapped_further_seen: None,
        },
    }
}

#[test]
fn oo_v9_some_pair() {
    let mut observations = oo_observations_none();
    observations.objects[0].label = Some("rsa_2048");
    observations.objects[0].creation = Some("generate_pair");
    observations.objects[0].birth = Some((3, 4));
    observations.objects[0].lifetime_reason = Some("session_closed");
    observations.objects[0].attribution_reason = Some("session_closed");
    observations.objects[0].requested.token.scalar = Some(1);
    observations.objects[0].requested.token.status = "value";
    observations.key_operations[0].metadata_at_use = "rsa_2048";
    observations.key_operations[0].inferred = Some(oo_inferred_some());
    observations.unknown_key_operations = vec![crate::key_operation_projection::UnknownAggRow {
        category: "sign",
        reason: "metadata_unknown",
        unit: "operations",
        completed: 1,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        mechanisms: vec![crate::key_operation_projection::UnknownMechCount {
            mechanism: 0x1087,
            terminals: 1,
        }],
    }];
    observations.gaps = vec![crate::key_operation_projection::GapRow {
        subject: "model",
        reason: crate::semantics_key_use::SAME_THREAD_NESTED_REASON,
        repeats: 1,
    }];
    // Two more rows so every size arm shape renders somewhere.
    let mut second = oo_key_none("i1");
    second.inferred = Some(crate::semantics_key_use::RowInference {
        family: crate::semantics_key_use::FamilyState {
            status: crate::semantics_key_use::InferredStatus::Inferred,
            value: None,
            completions: 1,
            value_completions: 0,
            conflict_value: None,
            conflict_completions: 0,
            further: 0,
            reason: None,
            further_seen: 0,
        },
        size: crate::semantics_key_use::SizeState {
            status: crate::semantics_key_use::InferredStatus::Inferred,
            detail: Some((
                crate::keymeta::SizeDetail::DsaClass {
                    label: "dsa_2048_224",
                    octets: 56,
                },
                crate::keymeta::EvidenceTag::SignOutput,
            )),
            completions: 1,
            conflict_detail: Some((
                crate::keymeta::SizeDetail::PqcSet {
                    parameter_set: "ml_kem_768",
                    octets: 1088,
                },
                crate::keymeta::EvidenceTag::SignOutput,
            )),
            further: 0,
            reason: None,
            further_seen: Vec::new(),
            rsa_further_seen: [0; crate::semantics_key_use::RSA_FURTHER_WORDS],
            wrapped_further_seen: None,
        },
    });
    observations.key_operations.push(second);
    let mut third = oo_key_none("i2");
    third.inferred = Some(crate::semantics_key_use::RowInference {
        family: crate::semantics_key_use::FamilyState {
            status: crate::semantics_key_use::InferredStatus::Inferred,
            value: None,
            completions: 1,
            value_completions: 0,
            conflict_value: None,
            conflict_completions: 0,
            further: 0,
            reason: None,
            further_seen: 0,
        },
        size: crate::semantics_key_use::SizeState {
            status: crate::semantics_key_use::InferredStatus::Inferred,
            detail: Some((
                crate::keymeta::SizeDetail::WrappedMaterial {
                    material_octets: 32,
                    octets: 64,
                },
                crate::keymeta::EvidenceTag::WrapOutput,
            )),
            completions: 1,
            conflict_detail: Some((
                crate::keymeta::SizeDetail::Eddsa {
                    curve: "ed25519",
                    octets: 64,
                },
                crate::keymeta::EvidenceTag::SignOutput,
            )),
            further: 0,
            reason: None,
            further_seen: Vec::new(),
            rsa_further_seen: [0; crate::semantics_key_use::RSA_FURTHER_WORDS],
            wrapped_further_seen: None,
        },
    });
    observations.key_operations.push(third);
    oo_assert_version(&observations, 9);
    let section = crate::key_operation_projection::object_observations_json(&observations);
    assert!(section["key_operations"][0]["inferred_family"]["value"].is_string());
    oo_check_pair("oo-v9-some", &section);
}
