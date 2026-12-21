
fn begin_for_call(scene: &JointScene, call: &ShapedS1, sequence: u64) -> [u8; 224] {
    let fid = crate::kinds::function_id(call.name).unwrap();
    let mut begin = begin_bytes_shaped(
        scene.thread,
        sequence,
        fid,
        0,
        (COOKIE, EXEC),
        call.session.unwrap_or(SESSION),
        call.mechanism,
        call.capture,
        call.input0,
        call.input1,
        call.flags,
    );
    // Requested pair 0: record[128..164], eight 4-byte cells, the
    // inspected count at +32 and the present flag at +33 — the same
    // list shape `end_bytes_getattr` emits for GET results.
    if call.request_invalid_span {
        assert!(
            call.request_cells.is_empty(),
            "an invalid span carries no inspected cells"
        );
        assert!(
            !call.request_truncated && !call.request_header_failure,
            "an invalid span carries no other list flags"
        );
        begin[160] = 0;
        begin[161] = 8;
    } else if !call.request_cells.is_empty() {
        assert!(
            call.request_cells.len() <= 8,
            "at most eight requested cells"
        );
        for (index, (kind, status, value)) in call.request_cells.iter().enumerate() {
            let base = 128 + index * 4;
            begin[base] = *kind;
            begin[base + 1] = *status;
            begin[base + 2..base + 4].copy_from_slice(&value.to_le_bytes());
        }
        begin[160] = call.request_cells.len() as u8;
        begin[161] = 1;
        if call.request_truncated {
            begin[161] |= 2;
        }
        if call.request_header_failure {
            begin[161] |= 4;
        }
    }
    // Requested pair 1: record[164..200], same shape (the private
    // template of `C_GenerateKeyPair`).
    if !call.request_cells_1.is_empty() {
        assert!(
            call.request_cells_1.len() <= 8,
            "at most eight requested cells"
        );
        for (index, (kind, status, value)) in call.request_cells_1.iter().enumerate() {
            let base = 164 + index * 4;
            begin[base] = *kind;
            begin[base + 1] = *status;
            begin[base + 2..base + 4].copy_from_slice(&value.to_le_bytes());
        }
        begin[196] = call.request_cells_1.len() as u8;
        begin[197] = 1;
    }
    begin
}

fn end_for_call(begin: &[u8; 224], call: &ShapedS1) -> [u8; 632] {
    match call.name {
        "C_CreateObject" => match call.result {
            Some(result) => {
                end_bytes_result(begin, OBJECT_ACTION_CREATE, call.rv, ENTRY_NS + 50, result)
            }
            None => end_bytes(begin, OBJECT_ACTION_CREATE, call.rv, ENTRY_NS + 50),
        },
        // F16 residual: keygen mints its output like creation, so
        // requested-only keygen templates reach the model.
        "C_GenerateKey" => {
            let mut end = match call.result {
                Some(result) => end_bytes_result(
                    begin,
                    OBJECT_ACTION_GENERATE,
                    call.rv,
                    ENTRY_NS + 50,
                    result,
                ),
                None => end_bytes(begin, OBJECT_ACTION_GENERATE, call.rv, ENTRY_NS + 50),
            };
            if call.result.is_none() {
                end[424..432].copy_from_slice(&CREATED_KEY.to_le_bytes());
            }
            end[506] = 1;
            end
        }
        "C_GenerateKeyPair" => {
            let mut end = end_bytes(begin, OBJECT_ACTION_PAIR, call.rv, ENTRY_NS + 50);
            // Tail result slots 0 (public) and 1 (private):
            // record[506]/[507] statuses, words at [424..432]/[432..440].
            let (public, private) = call
                .pair_results
                .expect("generate-pair tests name both result handles");
            assert_ne!(public, 0, "valid pair results are nonzero");
            assert_ne!(private, 0, "valid pair results are nonzero");
            assert_ne!(public, private, "pair halves never share a handle");
            end[506] = 1;
            end[424..432].copy_from_slice(&public.to_le_bytes());
            end[507] = 1;
            end[432..440].copy_from_slice(&private.to_le_bytes());
            end
        }
        "C_SignInit"
        | "C_VerifyInit"
        | "C_VerifySignatureInit"
        | "C_MessageSignInit"
        | "C_WrapKey" => end_bytes(begin, OBJECT_ACTION_ACCESS, call.rv, ENTRY_NS + 50),
        "C_DestroyObject" => end_bytes(begin, OBJECT_ACTION_DESTROY, call.rv, ENTRY_NS + 50),
        // Copy/Find carry result protocols, so their tails stay present.
        // Unknown outputs (`None`) read explicit unknown
        // (NotCaptured/Unreadable), never an absent row. Both authorize
        // result slot 0, which the validator requires non-absent:
        // status 7 marks it never captured. Valid overrides emit real
        // VALUE / Find-section bytes through the same conversion seam.
        "C_CopyObject" => {
            let mut end = end_bytes(begin, OBJECT_ACTION_COPY, call.rv, ENTRY_NS + 50);
            // Tail result slot 0: record[392 + 114]; word at +32.
            match call.copy_result {
                Some(word) => {
                    assert_ne!(word, 0, "valid COPY result is nonzero");
                    end[506] = 1;
                    end[424..432].copy_from_slice(&word.to_le_bytes());
                }
                None => {
                    end[506] = 7;
                }
            }
            end
        }
        "C_UnwrapKey" => {
            let mut end = end_bytes(begin, OBJECT_ACTION_UNWRAP, call.rv, ENTRY_NS + 50);
            // Tail result slot 0: record[392 + 114]; word at +32.
            match call.unwrap_result {
                Some(word) => {
                    assert_ne!(word, 0, "valid UNWRAP result is nonzero");
                    end[506] = 1;
                    end[424..432].copy_from_slice(&word.to_le_bytes());
                }
                None => {
                    end[506] = 7;
                }
            }
            end
        }
        "C_FindObjects" => {
            let mut end = end_bytes(begin, OBJECT_ACTION_FIND, call.rv, ENTRY_NS + 50);
            // Tail result slot 0: record[392 + 114].
            end[506] = 7;
            if let Some((handles, truncated)) = &call.find_handles {
                assert!(
                    handles.len() <= 8,
                    "at most eight find handles, got {}",
                    handles.len()
                );
                assert!(
                    !truncated || handles.len() == 8,
                    "truncation implies eight cells"
                );
                // Find section: len at +124, flags at +125, valid at
                // +126; cell statuses at +116..+124, words at
                // +48+8*i. Record base is 392.
                end[516] = handles.len() as u8;
                end[517] = u8::from(*truncated);
                end[518] = 1;
                for (i, word) in handles.iter().enumerate() {
                    assert_ne!(*word, 0, "valid FIND handle is nonzero");
                    end[508 + i] = 1;
                    let base = 440 + 8 * i;
                    end[base..base + 8].copy_from_slice(&word.to_le_bytes());
                }
            }
            end
        }
        "C_GetAttributeValue" => {
            end_bytes_getattr(begin, call.rv, ENTRY_NS + 50, &call.getattr_cells)
        }
        "C_EncapsulateKey" => end_bytes_kem(begin, OBJECT_ACTION_ENCAPSULATE, call),
        "C_DecapsulateKey" => end_bytes_kem(begin, OBJECT_ACTION_DECAPSULATE, call),
        _ => end_bytes_absent(begin, call.rv, ENTRY_NS + 50),
    }
}

/// KEM END with an explicit result (word, status): the default is the
/// healthy minted output; tests override for zero/unreadable/
/// unavailable cells. Tail result word at record[424..432], status at
/// record[506].
fn end_bytes_kem(begin: &[u8; 224], action: u8, call: &ShapedS1) -> [u8; 632] {
    let mut end = end_bytes(begin, action, call.rv, ENTRY_NS + 50);
    let (word, status) = call.kem_result.unwrap_or((KEM_OUTPUT_KEY, 1));
    end[424..432].copy_from_slice(&word.to_le_bytes());
    end[506] = status;
    end
}

/// Extend one 632-byte END to the 648-byte END+length form with a
/// validated OK trailer carrying `value` (keymeta Task 2 wire
/// form): the target function reads the call's id and the kind
/// derives from the call's evidence row (or a relay outer's relayed
/// kind), exactly as the BPF length programs emit. Panics unless the
/// call names a length endpoint.
fn end_with_length_trailer(end: &[u8; 632], name: &str, value: u64) -> Vec<u8> {
    use p11scope_ebpf_common::ARG_NONE;
    use p11scope_ebpf_common::evidence_table::{
        LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR, LENGTH_STATUS_OK, LENGTH_TRAILER_VERSION,
        evidence_position,
    };
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES, LengthTrailer,
    };
    let fid = crate::kinds::function_id(name).unwrap();
    let relay = p11scope_ebpf_common::evidence_table::length_relay_kind(fid);
    let row = evidence_position(fid);
    assert!(
        row.is_some() || relay.is_some(),
        "{name}: a length endpoint"
    );
    let row = row.unwrap_or(p11scope_ebpf_common::evidence_table::EvidencePosition {
        function: "relay outer",
        length_cell_arg: ARG_NONE,
        length_scalar_arg: ARG_NONE,
        info: false,
    });
    assert!(!row.info, "no trailer on an info endpoint");
    let kind = if let Some(kind) = relay {
        kind
    } else if row.length_cell_arg != ARG_NONE && row.length_scalar_arg == ARG_NONE {
        LENGTH_KIND_SCELL
    } else if row.length_scalar_arg != ARG_NONE && row.length_cell_arg == ARG_NONE {
        LENGTH_KIND_VSCALAR
    } else {
        panic!("{name} carries no single length position");
    };
    let mut full = *end;
    full[24 + 108..24 + 112].copy_from_slice(&fid.to_le_bytes());
    let trailer = LengthTrailer {
        version: LENGTH_TRAILER_VERSION,
        kind,
        status: LENGTH_STATUS_OK,
        reserved: [0; 4],
        value,
    };
    // SAFETY: the frozen repr(C) trailer holds only initialized
    // integer fields; the journal validator re-checks it on ingest.
    let trailer_bytes: &[u8] =
        unsafe { std::slice::from_raw_parts((&trailer as *const LengthTrailer).cast::<u8>(), 16) };
    let mut wire = vec![0u8; JOURNAL_END_LENGTH_BYTES];
    wire[..JOURNAL_END_FULL_BYTES].copy_from_slice(&full);
    wire[2..4].copy_from_slice(&(JOURNAL_END_LENGTH_BYTES as u16).to_le_bytes());
    wire[JOURNAL_END_FULL_BYTES..].copy_from_slice(trailer_bytes);
    wire
}

/// Ingest the paired call's native records in their original order.
fn ingest_call(scene: &mut JointScene, call: &ShapedS1, position: u64) {
    ingest_begin_for_position(scene, call, position);
    ingest_end_for_position(scene, call, position);
}

/// Ingest one admitted call's BEGIN only (nested twins): the paired
/// bytes stay retained for the later END ingest.
fn ingest_begin_for_position(scene: &mut JointScene, call: &ShapedS1, position: u64) {
    let begin = *scene
        .paired_begins
        .get(&position)
        .expect("original paired BEGIN for this exact H0 admission");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) =
        decode_journal_record(&begin, &scene.descriptors).expect("paired BEGIN")
    else {
        panic!("BEGIN input")
    };
    assert_eq!(
        native.descriptor() - 1,
        crate::kinds::function_id(call.name).unwrap()
    );
    scene.sequence = scene.sequence.max(native.sequence());
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::BeginAdmitted,
        "{} begin admits",
        call.name
    );
}

/// Ingest one admitted call's END only (nested twins): consumes the
/// paired BEGIN retained by the begin ingest.
fn ingest_end_for_position(scene: &mut JointScene, call: &ShapedS1, position: u64) {
    let begin = scene
        .paired_begins
        .remove(&position)
        .expect("retained paired BEGIN for this exact H0 admission");
    let base = end_for_call(&begin, call);
    let extended;
    let end: &[u8] = match call.length_value {
        Some(value) => {
            extended = end_with_length_trailer(&base, call.name, value);
            &extended
        }
        None => &base,
    };
    assert_eq!(
        scene.ingest(end),
        JournalDisposition::EndStaged,
        "{} end stages",
        call.name
    );
}

/// Attest + stage + ingest one call's quantum; seal separately so
/// tests drive success and failure arms explicitly. Returns the
/// admitted S1 payload for the direct twin plus its H0 position.
fn prepare_call(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    call: &ShapedS1,
) -> (SemanticCall, u64) {
    let (facts, position) = attest_and_stage(scene, staging, call);
    ingest_call(scene, call, position);
    (facts, position)
}

fn sign_flow() -> Vec<ShapedS1> {
    vec![
        ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Verify", CkRv::SIGNATURE_INVALID.0, 0, op_capture()),
        ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture()),
    ]
}

fn assert_s1_equal(joint: &EdgeSemantics, direct: &EdgeSemantics) {
    assert_eq!(
        (
            joint.calls(),
            joint.started(),
            joint.completed(),
            joint.cancelled(),
            joint.failed(),
            joint.unknown(),
            joint.orphans(),
            joint.dropped(),
            joint.id_exhaustions(),
        ),
        (
            direct.calls(),
            direct.started(),
            direct.completed(),
            direct.cancelled(),
            direct.failed(),
            direct.unknown(),
            direct.orphans(),
            direct.dropped(),
            direct.id_exhaustions(),
        ),
        "S1 counters match"
    );
    assert_eq!(joint.mechanisms().len(), direct.mechanisms().len());
    for (id, a) in joint.mechanisms() {
        let b = direct.mechanisms().get(id).expect("same mechanism row");
        assert_eq!((a.calls, a.errors), (b.calls, b.errors));
        assert_eq!(a.ops, b.ops);
        assert_eq!(a.last_seen_ns, b.last_seen_ns);
        assert_eq!(a.functions, b.functions);
        assert_eq!(a.returns, b.returns);
        assert_eq!(a.truncated, b.truncated);
    }
    assert_eq!(joint.evidence(), direct.evidence());
    assert_eq!(joint.active_summary(), direct.active_summary());
    assert_eq!(joint.label(), direct.label());
}

/// G11/H9-§1: one S1 feed — Joint replay through sealed H8 authority
/// reduces each authorized payload exactly once with S1 totals
/// identical to direct reduction; model facts appear only in Joint.
#[test]
fn key_operation_single_feed_exactly_once() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    assert_eq!(staging.mode(), FeedMode::Joint);
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    for call in sign_flow() {
        let (facts, _) = prepare_call(&mut scene, &mut staging, &call);
        let success = scene.seal().expect("single-call quantum seals");
        assert_eq!(success.prefix.settled().len(), 1);
        let (outcome, refused) = staging.apply_seal(
            &success,
            &scene.model,
            scene.adapter.ledger_mut(),
            &mut joint,
            &mut keyuse,
            instance,
            &mut joint_sink,
            None,
        );
        assert_eq!(
            outcome,
            SealApplyOutcome::ReplayedOne,
            "{} replays once",
            call.name
        );
        assert_eq!(refused, 0, "no bound refusal in the quantum");
        // The direct twin reduces the same proved payload once.
        let origin = EffectOrigin::from(&facts);
        direct.observe_with_effects(&facts, &origin, &mut direct_sink);
        // One visit per accepted completed call on both feeds: equal
        // effects, equal counters, after every call.
        assert_eq!(strip_receipts(&joint_sink), direct_sink, "S1 shapes match");
        assert_s1_equal(&joint, &direct);
    }
    assert_eq!(
        (joint.started(), joint.completed(), joint.failed()),
        (2, 1, 1)
    );
    assert_eq!(joint.orphans(), 1, "uninitialized C_SignMessage orphans");
    assert_eq!(joint.calls(), 6);
    assert_eq!(staging.reduced(), 6);

    // --- S1Only is permanent: no receipt upgrades it, no replay. ---
    let mut s1only = JointStaging::select_s1_only();
    assert_eq!(s1only.mode(), FeedMode::S1Only);
    let facts = SemanticCall {
        function: "C_Sign".into(),
        ..SemanticCall::default()
    };
    let origin = EffectOrigin::from(&facts);
    assert_eq!(
        s1only.stage(facts.clone(), origin.clone(), 1, scene.adapter.ledger_mut()),
        Err(StagingRefusal::NotJoint)
    );
    // A receipt arriving after S1Only selection changes nothing: no
    // upgrade path exists, and staging still refuses.
    let _late_receipt = scene.bootstrap();
    assert_eq!(s1only.mode(), FeedMode::S1Only);
    assert_eq!(
        s1only.stage(facts, origin, 2, scene.adapter.ledger_mut()),
        Err(StagingRefusal::NotJoint)
    );

    // --- An untouched S1Only feed may select Joint once, late. The
    // birth cut (journal consumption, 41) never fences the H0
    // position space: the first call at H0 position 1 stages. ---
    let mut late = JointStaging::select_s1_only();
    let late_receipt = BootstrapReceipt::scripted(
        scene.proof,
        BirthKind::ExecMarker,
        41,
        scene.fixture.attachment().generation(),
    );
    assert!(late.upgrade_eligible());
    assert!(late.upgrade_to_joint(&late_receipt));
    assert_eq!(late.mode(), FeedMode::Joint);
    assert!(!late.upgrade_to_joint(&late_receipt), "one-shot");
    let late_facts = SemanticCall {
        function: "C_Sign".into(),
        ..SemanticCall::default()
    };
    let late_origin = EffectOrigin::from(&late_facts);
    assert_eq!(
        late.stage(late_facts, late_origin, 1, scene.adapter.ledger_mut()),
        Ok(()),
        "H0 position 1 stages below a journal-scale cut"
    );
    assert!(!JointStaging::select_joint(Some(&late_receipt)).upgrade_eligible());

    // --- An already-reduced call is never replayed. ---
    let mut scene2 = JointScene::new();
    let bootstrap2 = scene2.bootstrap();
    let mut staging2 = JointStaging::select_joint(Some(&bootstrap2));
    let mut edge2 = EdgeSemantics::default();
    let mut sink2 = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let (facts, _) = prepare_call(
        &mut scene2,
        &mut staging2,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let success = scene2.seal().expect("quantum seals");
    let (outcome, refused) = staging2.apply_seal(
        &success,
        &scene2.model,
        scene2.adapter.ledger_mut(),
        &mut edge2,
        &mut keyuse,
        instance,
        &mut sink2,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    assert_eq!(refused, 0);
    // Restaging the same H0 position after reduction refuses.
    let origin = EffectOrigin::from(&facts);
    assert_eq!(
        staging2.stage(facts.clone(), origin.clone(), 1, scene.adapter.ledger_mut()),
        Err(StagingRefusal::ReplayRefused)
    );
    // Staging at or below the consumed frontier refuses even with
    // fresh facts.
    let mut older = facts.clone();
    older.ts_ns += 1;
    assert_eq!(
        staging2.stage(older, origin, 1, scene.adapter.ledger_mut()),
        Err(StagingRefusal::ReplayRefused)
    );
}

/// Controller ruling v080-nss-ec-double R2 (2026-11-21),
/// production-path positive twin: real journal bytes with one native
/// thread throughout — a sign self-test (`C_SignInit` + `C_Sign`)
/// strictly inside an open `C_GenerateKeyPair` on the same session is
/// same-thread nested re-entry. The keygen outputs bind (no
/// tombstone), the self-test joins stay conservative under the
/// precise internal gap, the helper reads that gap back for the H9
/// terminal route, and the caller's later sign binds to the created
/// key. Row-level routing of the internal terminal is pinned by
/// `key_operation_same_thread_nested_terminal_routes`.
#[test]
fn key_operation_same_thread_nested_binds() {
    use crate::semantics_objects::{ObjectEffect, ObjectGap};
    const PUBLIC: u64 = 0xD2D2_D2D2_D2D2_D2D2;
    const PRIVATE: u64 = 0xD3D3_D3D3_D3D3_D3D3;
    let mut scene = JointScene::new();

    // Open the session first: production sessions are live long
    // before any keygen. (Without this, the first-ending nested
    // call would mint the session and the outer would strand on
    // StaleOrigin instead of reaching interference.)
    let mut open = ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0);
    open.session = Some(SESSION);
    let admitted = admit_call_input(&mut scene, &open);
    scene.adapter.attest_key(&admitted).expect("open attests");
    ingest_call(&mut scene, &open, admitted.h0_ordinal());
    let opened = scene.seal().expect("open quantum seals");
    assert!(
        opened
            .effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::SessionOpened { .. })),
        "the session opens first"
    );

    let mut pair = ShapedS1::shaped("C_GenerateKeyPair", CkRv::OK.0, 0, 0);
    pair.pair_results = Some((PUBLIC, PRIVATE));
    let mut selftest_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    selftest_init.input0 = Some((PUBLIC, 1));
    let selftest_sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    // Admit in END order (production H0) with begin-order journal
    // sequences, all on thread 1.
    let admitted = admit_call_input_with_sequence(&mut scene, &selftest_init, 1, 3);
    scene.adapter.attest_key(&admitted).expect("init attests");
    let init_pos = admitted.h0_ordinal();
    let admitted = admit_call_input_with_sequence(&mut scene, &selftest_sign, 1, 4);
    scene.adapter.attest_key(&admitted).expect("sign attests");
    let sign_pos = admitted.h0_ordinal();
    let admitted = admit_call_input_with_sequence(&mut scene, &pair, 1, 2);
    scene.adapter.attest_key(&admitted).expect("pair attests");
    let pair_pos = admitted.h0_ordinal();

    // Ingest in wire order, then one seal: the settlement watermark
    // holds every nested end until the outer call completes, so all
    // model effects land here in cut order.
    ingest_begin_for_position(&mut scene, &pair, pair_pos);
    ingest_begin_for_position(&mut scene, &selftest_init, init_pos);
    ingest_end_for_position(&mut scene, &selftest_init, init_pos);
    ingest_begin_for_position(&mut scene, &selftest_sign, sign_pos);
    ingest_end_for_position(&mut scene, &selftest_sign, sign_pos);
    ingest_end_for_position(&mut scene, &pair, pair_pos);
    let sealed = scene.seal().expect("nested quantum seals");
    let settled_for = |name: &str| {
        let fid = crate::kinds::function_id(name).unwrap();
        sealed
            .prefix
            .settled()
            .iter()
            .find(|settled| settled.function == fid)
            .expect("nested call settled")
    };
    let outer = settled_for("C_GenerateKeyPair");
    let init = settled_for("C_SignInit");

    // The keygen bound both outputs with no gap of its own.
    let mut public = None;
    let mut created = 0u32;
    for effect in &sealed.effects.effects {
        if let ObjectEffect::Created {
            call, slot, object, ..
        } = effect
            && *call == outer.ticket
        {
            created += 1;
            if *slot == 0 {
                public = Some(*object);
            }
        }
    }
    assert_eq!(created, 2, "both keygen outputs bind");
    let public = public.expect("the public half minted slot 0");
    assert!(
        !sealed.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved { call, .. } if *call == outer.ticket
        )),
        "the keygen binds with no gap at all"
    );
    assert!(
        !crate::semantics_key_use::KeyUseReducer::is_same_thread_nested(
            &sealed.effects.effects,
            outer
        ),
        "the keygen reads back not-nested"
    );

    // The self-test init keeps its conservative join under the
    // precise gap, which H9 reads back for the terminal route. (The
    // bare single-part sign is model-Neutral: ordering only, never
    // an object effect — its S1 terminal joins the init's open.)
    assert!(
        sealed.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved { call, reason }
                if *call == init.ticket && *reason == ObjectGap::SameThreadNested
        )),
        "the self-test join stays conservative under the precise gap"
    );
    assert!(
        crate::semantics_key_use::KeyUseReducer::is_same_thread_nested(
            &sealed.effects.effects,
            init
        ),
        "H9 reads the internal gap for the terminal route"
    );

    // The caller's later sign binds to the created public key: no
    // tombstone was laid on the outer outputs.
    let mut use_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    use_init.input0 = Some((PUBLIC, 1));
    let admitted = admit_call_input(&mut scene, &use_init);
    scene.adapter.attest_key(&admitted).expect("use attests");
    ingest_call(&mut scene, &use_init, admitted.h0_ordinal());
    let used = scene.seal().expect("use quantum seals");
    let use_id = crate::kinds::function_id("C_SignInit").unwrap();
    let use_ticket = used
        .prefix
        .settled()
        .iter()
        .find(|settled| settled.function == use_id)
        .expect("use settled")
        .ticket;
    assert!(
        used.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Referenced { call, object, .. }
                if *call == use_ticket && *object == public
        )),
        "the later use references the created public key"
    );

    // Projection gaps: the one precise internal join (the bare
    // sign is model-Neutral and counts none), no generic overlap,
    // no tombstone breakage.
    let projection = scene.model.project();
    assert_eq!(projection.objects.len(), 2);
    assert_eq!(projection.gap(ObjectGap::SameThreadNested), 1);
    assert_eq!(projection.gap(ObjectGap::SameSessionOverlap), 0);
    assert_eq!(projection.gap(ObjectGap::DependencyBroken), 0);
}

/// Controller ruling v080-nss-ec-double R2: H9 routes an internal
/// call's receipt-less terminal to the named `same_thread_nested`
/// unknown row (v9 section), while an ordinary receipt-less terminal
/// keeps `unbound`. Driven through the real edge and reducer into a
/// committed section.
#[test]
fn key_operation_same_thread_nested_terminal_routes() {
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::CompletionEvidence;
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    let replay = |edge: &mut EdgeSemantics,
                  sink: &mut Vec<OperationEffect>,
                  call: &SemanticCall,
                  internal: bool| {
        let origin = EffectOrigin::from(call);
        edge.observe_joint_with_resources(
            call,
            &origin,
            &[],
            &CompletionEvidence::NONE,
            internal,
            sink,
        )
        .expect("replay fits");
    };
    // Internal sign: receipt-less start and end on the internal route.
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    replay(&mut edge, &mut sink, &c, true);
    let c = op("C_Sign", 7, 200);
    replay(&mut edge, &mut sink, &c, true);
    // Ordinary receipt-less verify (control).
    let c = init("C_VerifyInit", 7, RSA_PKCS, 300);
    replay(&mut edge, &mut sink, &c, false);
    let c = op("C_Verify", 7, 400);
    replay(&mut edge, &mut sink, &c, false);
    for effect in &sink {
        keyuse.observe_effect(instance, effect, Some(&mut assoc_ledger), None);
    }
    let scene = JointScene::new();
    let staging = JointStaging::select_s1_only();
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let internal: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .filter(|row| {
            row.category == "sign"
                && row.reason == crate::semantics_key_use::SAME_THREAD_NESTED_REASON
        })
        .collect();
    assert_eq!(internal.len(), 1, "exactly one internal sign row");
    assert_eq!(
        (
            internal[0].completed,
            internal[0].failed,
            internal[0].cancelled,
            internal[0].unknown,
            internal[0].active,
        ),
        (1, 0, 0, 0, 0),
        "the internal terminal counts exactly once"
    );
    assert!(
        committed.unknown_key_operations.iter().any(|row| {
            row.category == "verify" && row.reason == "unbound" && row.completed == 1
        }),
        "the control terminal keeps unbound"
    );
    assert_eq!(
        crate::key_operation_projection::observations_version(&committed),
        crate::key_operation_projection::OBSERVATIONS_VERSION_V9,
        "the internal row promotes its section to v9"
    );
    let rendered = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(rendered["version"], 9);
    assert!(
        rendered["unknown_key_operations"]
            .as_array()
            .expect("unknown rows render")
            .iter()
            .any(|row| row["category"] == "sign" && row["reason"] == "same_thread_nested"),
        "the rendered section names the nested row"
    );
}

/// RV R2 F3 (D3): a nested keygen direct also names
/// `same_thread_nested`. A receipt-less `C_GenerateKey` direct with
/// `internal=true` drives through the real edge and reducer into a
/// committed section, asserting the `(generate_key,
/// same_thread_nested)` row and v9.
#[test]
fn key_operation_same_thread_nested_direct_routes() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V9, object_observations_json, observations_version,
    };
    use crate::keymeta::CompletionEvidence;
    use crate::semantics_edge::EffectOrigin;
    let instance = RegistryInstanceId::from_raw(3);
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    let c = op("C_GenerateKey", 7, 100);
    edge.observe_joint_with_resources(
        &c,
        &EffectOrigin::from(&c),
        &[],
        &CompletionEvidence::NONE,
        true,
        &mut sink,
    )
    .expect("nested direct replays");
    for effect in &sink {
        keyuse.observe_effect(instance, effect, Some(&mut assoc_ledger), None);
    }
    let scene = JointScene::new();
    let staging = JointStaging::select_s1_only();
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V9,
        "the nested direct promotes its section to v9"
    );
    let row = committed
        .unknown_key_operations
        .iter()
        .find(|row| {
            row.category == "generate_key"
                && row.reason == crate::semantics_key_use::SAME_THREAD_NESTED_REASON
        })
        .expect("the nested direct names (generate_key, same_thread_nested)");
    assert_eq!(
        (
            row.completed,
            row.failed,
            row.cancelled,
            row.unknown,
            row.active,
        ),
        (1, 0, 0, 0, 0),
        "the nested direct counts exactly once"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(rendered["version"], 9);
}

/// A rowless nested gap still promotes its section to v9: a nested
/// call with no key-operation terminal (a non-key use inside another
/// call) names the gap without any unknown row.
#[test]
fn key_operation_same_thread_nested_gap_promotes_v9() {
    use crate::key_operation_projection::{
        GapRow, OBSERVATIONS_VERSION, OBSERVATIONS_VERSION_V9, ObjectObservations,
        observations_version,
    };
    let mut bare = ObjectObservations::unavailable(1, "journal_unavailable");
    assert_eq!(observations_version(&bare), OBSERVATIONS_VERSION);
    bare.gaps.push(GapRow {
        subject: "model",
        reason: crate::semantics_key_use::SAME_THREAD_NESTED_REASON,
        repeats: 1,
    });
    assert_eq!(observations_version(&bare), OBSERVATIONS_VERSION_V9);
}
