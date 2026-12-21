
/// Item 12 (model leg): hostile result cells mint nothing. Null,
/// zero and unreadable cells (and a half-open tail) create no
/// output while the proved input use stands.
#[test]
fn key_operation_kem_hostile_result_mints_nothing() {
    // (word, status, gap): every non-handle cell shape reports
    // output_unreadable while the proved input use stands.
    for (word, status, gap) in [
        (0u64, 2u8, "output_unreadable"),
        (0u64, 3u8, "output_unreadable"),
        (0u64, 7u8, "output_unreadable"),
    ] {
        for (name, capture) in [
            ("C_EncapsulateKey", kem_encap_capture()),
            ("C_DecapsulateKey", kem_decap_capture()),
        ] {
            let mut scene = JointScene::new();
            let bootstrap = scene.bootstrap();
            let mut staging = JointStaging::select_joint(Some(&bootstrap));
            let mut joint = EdgeSemantics::default();
            let mut keyuse = KeyUseReducer::new();
            let mut sink = Vec::new();
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
            );
            let before = scene.model.project().objects.len();
            let hostile = ShapedS1 {
                kem_result: Some((word, status)),
                ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture)
            };
            let (_, _, success) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &hostile,
            );
            assert_eq!(
                referenced_effects(&success).len(),
                1,
                "{name} status {status}: the proved input use stands"
            );
            assert_eq!(
                scene.model.project().objects.len(),
                before,
                "{name} status {status}: hostile cell mints nothing"
            );
            let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
            assert!(
                committed.gaps.iter().any(|row| row.reason == gap),
                "{name} status {status}: the lost output names {gap}"
            );
        }
    }
}

/// Item 13 (journal leg): under T0 the KEM journal record carries
/// no template authorization. A KEM BEGIN with a nonzero requested
/// list refuses decode; absent pairs stay all-zero on the wire.
#[test]
fn key_operation_kem_t0_rejects_templated_begin() {
    let descriptors = publish_object_descriptors();
    verify_object_descriptors(&descriptors);
    let scene = JointScene::new();
    for (index, name) in ["C_EncapsulateKey", "C_DecapsulateKey"]
        .into_iter()
        .enumerate()
    {
        let call = ShapedS1::shaped(name, CkRv::OK.0, 0x17, kem_encap_capture());
        let begin = begin_for_call(&scene, &call, index as u64 + 1);
        // Healthy KEM BEGIN decodes with absent template pairs.
        let p11scope_ebpf_common::object_journal::JournalRecord::Begin(validated) =
            decode_journal_record(&begin, &descriptors).expect("healthy KEM BEGIN")
        else {
            panic!("{name} BEGIN input");
        };
        assert_eq!(validated.requested_pair(0), [0u8; 36]);
        assert_eq!(validated.requested_pair(1), [0u8; 36]);
        // Any nonzero requested byte refuses: no KEM template read
        // exists to authorize it.
        for offset in [128usize, 160, 164, 196] {
            let mut bad = begin;
            bad[offset] = 1;
            assert!(
                decode_journal_record(&bad, &descriptors).is_none(),
                "{name} offset {offset}: templated BEGIN refuses"
            );
        }
    }
}

/// Item 14: one KEM result is never a pair. Sequential KEM outputs
/// mint independently; no pair_duplicate rule fires with slot 1
/// absent (the capture-side partial flag is pinned by the KEM
/// return-spy test).
#[test]
fn key_operation_kem_single_result_is_never_a_pair() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    // Two sequential encapsulations with distinct outputs: each
    // mints; neither completion sees a pair sibling.
    const SECOND_KEY: u64 = 0xD0D0_D0D0_D0D0_D0D0;
    for output in [KEM_OUTPUT_KEY, SECOND_KEY] {
        let kem = ShapedS1 {
            kem_result: Some((output, 1)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        };
        drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &kem,
        );
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let minted = committed
        .objects
        .iter()
        .filter(|row| row.creation == Some("encapsulate"))
        .count();
    assert_eq!(minted, 2, "both sequential outputs mint");
    assert!(
        !committed
            .gaps
            .iter()
            .any(|row| row.reason == "pair_duplicate"),
        "no pair rule fires with slot 1 absent"
    );
    // One receipt per call, each bound to its own input.
    assert_eq!(direct_receipts(&sink).len(), 2);
}

/// Item 17: retirement. A KEM input retired between the call's
/// begin snapshot and its completion never joins: the overlapping
/// same-session destroy is interference, so the stale original
/// binds no reference, gains no replacement view, and mints no
/// output (the completion's output handle tombstones).
#[test]
fn key_operation_kem_stale_input_is_never_replaced() {
    use crate::semantics_objects::journal::StagingLedger;
    use crate::semantics_objects::{
        CallKey, CompleteInputPrefix, CompletedFact, HandleInput, MechanismEvidence, ObjectDomain,
        ObjectEffect, ObjectHandle, ObjectSemantics, OriginFact, RefCut, ResultSlot, SessionHandle,
        SlotScope,
    };
    let domain = ObjectDomain::reference(1, 1, 1, 1, 1);
    let mut model = ObjectSemantics::new();
    model.register_domain(domain).expect("domain registers");
    let mut ledger = StagingLedger::new();
    let session = SessionHandle::new(7).unwrap();
    let input = ObjectHandle::new(0xA11CE).unwrap();
    let output = ObjectHandle::new(0xB0B).unwrap();
    let scope = SlotScope::reference_known(3, 1);
    let origin = |cut: u64, key: u64, function: u32, inputs| OriginFact {
        domain,
        cut: RefCut::reference(cut),
        key: CallKey::reference(key),
        entry_ns: 100 + cut,
        function,
        session: HandleInput::Value(session),
        inputs,
        requested: [None, None],
        entry_mechanism: MechanismEvidence::Value(0x17),
        scope,
        entry_output: crate::semantics_objects::OutputEvidence::NonNull,
        thread: cut,
    };
    let completed = |cut: u64, results| CompletedFact {
        cut: RefCut::reference(cut),
        end_ns: 200 + cut,
        rv: CkRv::OK.0,
        return_mechanism: MechanismEvidence::Value(0x17),
        results,
        session_out: HandleInput::Value(session),
        found: crate::semantics_objects::FindResult::NotCaptured,
        attributes: None,
        thread: cut,
    };
    let create = crate::kinds::function_id("C_CreateObject").unwrap();
    let destroy = crate::kinds::function_id("C_DestroyObject").unwrap();
    let encap = crate::kinds::function_id("C_EncapsulateKey").unwrap();
    // Create the input and settle it.
    let token = model
        .begin(
            origin(1, 11, create, [HandleInput::Absent, HandleInput::Absent]),
            &mut ledger,
        )
        .expect("create begins");
    model.complete(
        token,
        completed(2, [ResultSlot::Handle(input), ResultSlot::NotCaptured]),
        &mut ledger,
    );
    model.settle(
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(2),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut ledger,
    );
    // Capture the input's opaque id before retirement: views carry
    // no handle.
    let created: Vec<_> = model.project().objects.iter().map(|view| view.id).collect();
    assert_eq!(created.len(), 1);
    // KEM begins (snapshot binds the live input), then the input is
    // destroyed, then the KEM call completes: the completion replays
    // after the retirement.
    let kem = model
        .begin(
            origin(
                3,
                13,
                encap,
                [HandleInput::Value(input), HandleInput::Absent],
            ),
            &mut ledger,
        )
        .expect("KEM begins");
    let goodbye = model
        .begin(
            origin(
                4,
                14,
                destroy,
                [HandleInput::Value(input), HandleInput::Absent],
            ),
            &mut ledger,
        )
        .expect("destroy begins");
    model.complete(
        goodbye,
        completed(5, [ResultSlot::NotCaptured, ResultSlot::NotCaptured]),
        &mut ledger,
    );
    model.complete(
        kem,
        completed(6, [ResultSlot::Handle(output), ResultSlot::NotCaptured]),
        &mut ledger,
    );
    let effects = model.settle(
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(6),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut ledger,
    );
    assert!(
        !effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::Referenced { .. })),
        "the stale input binds no reference"
    );
    // The retired input's access stays ended; the interfered
    // output never mints. Exactly one view (no rebound view for
    // the stale handle, no output view), the input one retired
    // with no reference bound.
    let views = model.project().objects;
    assert_eq!(views.len(), 1);
    let stale = views
        .iter()
        .find(|view| view.id == created[0])
        .expect("the input view survives");
    assert!(
        !matches!(stale.lifetime, crate::semantics_objects::Lifetime::Live),
        "the input view stays retired"
    );
    assert_eq!(stale.references, 0, "the stale input binds no reference");
    assert_eq!(stale.key_uses, 0, "the stale input counts no key use");
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Created { .. } | ObjectEffect::FirstObserved { .. }
        )),
        "the interfered completion mints nothing"
    );
}

/// Item 17 (Joint leg): an OK-returning KEM call against an
/// already-retired input first-observes (generic rebound
/// semantics, shared with derive/unwrap): the retired object
/// itself gains no reference and stays destroyed, while the
/// fresh first-observed input binds a receipt with unknown
/// metadata. (Truly unprovable inputs stay receipt-less per the
/// unproved twins; INVALID_HANDLE ends access per bad_handle.)
#[test]
fn key_operation_kem_retired_input_stays_unavailable() {
    use crate::semantics_objects::ObjectEffect;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0),
    );
    let retired_id = scene.model.project().objects[0].id;
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    // The join targets a fresh first-observed view, never the
    // retired object.
    assert!(
        success
            .effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::FirstObserved { .. })),
        "the rebound handle first-observes"
    );
    let referenced = referenced_effects(&success);
    assert_eq!(referenced.len(), 1);
    match &referenced[0] {
        ObjectEffect::Referenced { object, .. } => {
            assert_ne!(*object, retired_id, "the retired object gains no reference")
        }
        other => panic!("expected Referenced, got {other:?}"),
    }
    let views = scene.model.project().objects;
    let retired = views
        .iter()
        .find(|view| view.id == retired_id)
        .expect("the retired view survives");
    assert!(
        matches!(
            retired.lifetime,
            crate::semantics_objects::Lifetime::Destroyed
        ),
        "the retired view stays destroyed"
    );
    assert_eq!(retired.references, 0);
    assert_eq!(retired.key_uses, 0);
    let receipts = direct_receipts(&sink);
    assert_eq!(receipts.len(), 1);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    // DEMO-4: the fresh first-observed input rows per-key under the
    // `unknown` metadata label (never the retired object); nothing
    // lands in the capture-wide metadata_unknown bucket.
    let unknown: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed))
        .collect();
    assert_eq!(unknown, Vec::<(&str, &str, u64)>::new());
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "encapsulate" && row.metadata_at_use == "unknown")
        .expect("the first-observed input rows per-key");
    assert_eq!(row.completed, 1);
    assert_ne!(row.object, retired_id.as_u64());
}

/// Item 18: later qualification is forward-only. A KEM output's
/// `unknown` row never backfills; a later GET qualifies only
/// later uses; an AES-established output qualifies its later use
/// normally.
#[test]
fn key_operation_kem_later_use_qualifies_forward_only() {
    // First use partitions unknown; a later GET establishes AES
    // metadata; the second use proves a row. The first summary is
    // never rewritten.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(unknown_metadata_rows(&committed), vec![("encapsulate", 1)]);
    assert!(committed.unknown_key_operations.is_empty());
    // Establish AES metadata on the KEM *input* (the created key):
    // the next KEM use of that input proves its row.
    let aes = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1Fu16), (4u8, 1u8, 32u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &aes,
    );
    drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_DecapsulateKey", CkRv::OK.0, 0x17, kem_decap_capture()),
    );
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    // The earlier unknown-metadata row stands untouched (no
    // backfill); the later qualified use proves its own labelled row.
    assert_eq!(unknown_metadata_rows(&committed), vec![("encapsulate", 1)]);
    assert!(committed.unknown_key_operations.is_empty());
    assert_eq!(committed.key_operations.len(), 2);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.metadata_at_use != "unknown")
        .expect("the qualified later use");
    assert_eq!(row.category, "decapsulate");
    assert_eq!(row.role, "decapsulation_key");
    assert_eq!(row.metadata_at_use, "aes_256");
    assert_eq!(row.completed, 1);
}

/// Item 18 (created-output twin): the actual minted output of each
/// KEM family flows into the later use — never the original input.
/// Its first use stays unknown; independently established metadata
/// (generic-secret or AES) qualifies only a subsequent use of that
/// same output — R2 new-site: generic-secret gained a label family,
/// so both GET shapes prove. Earlier same-category `unknown` rows
/// and receipt snapshots never change (no backfill). Each
/// establishment runs on its own output: sequential contradictory
/// GETs would conflict on KeyType instead of qualifying.
#[test]
fn key_operation_kem_created_output_later_use_m2_twins() {
    for (
        produce_name,
        produce_capture,
        output_word,
        consume_name,
        consume_capture,
        category,
        role,
    ) in [
        (
            "C_EncapsulateKey",
            kem_encap_capture(),
            0xE001u64,
            "C_DecapsulateKey",
            kem_decap_capture(),
            "decapsulate",
            "decapsulation_key",
        ),
        (
            "C_DecapsulateKey",
            kem_decap_capture(),
            0xD001u64,
            "C_EncapsulateKey",
            kem_encap_capture(),
            "encapsulate",
            "encapsulation_key",
        ),
    ] {
        for (cells, expected) in [
            (
                vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x10u16), (4u8, 1u8, 32u16)],
                "generic_256",
            ),
            (
                vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1Fu16), (4u8, 1u8, 32u16)],
                "aes_256",
            ),
        ] {
            let mut scene = JointScene::new();
            let bootstrap = scene.bootstrap();
            let mut staging = JointStaging::select_joint(Some(&bootstrap));
            let mut joint = EdgeSemantics::default();
            let mut keyuse = KeyUseReducer::new();
            let mut sink = Vec::new();
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
            );
            let input_id = commit(1, &[&staging], &scene.model.project(), &keyuse)
                .objects
                .iter()
                .find(|row| row.creation == Some("create"))
                .expect("the create quantum publishes its input")
                .object;
            // Produce: the family mints its actual output word.
            let (_, _, produced) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1 {
                    input0: Some((CREATED_KEY, 1)),
                    input1: Some((0, 0)),
                    kem_result: Some((output_word, 1)),
                    ..ShapedS1::shaped(produce_name, CkRv::OK.0, 0x17, produce_capture)
                },
            );
            let output_id = produced
                .effects
                .effects
                .iter()
                .find_map(|effect| match effect {
                    crate::semantics_objects::ObjectEffect::Created { object, .. } => Some(*object),
                    _ => None,
                })
                .expect("the production quantum mints its output")
                .as_u64();
            assert_ne!(output_id, input_id, "output and input are distinct views");
            // First use of the output: unknown (no metadata yet). The
            // use joins the OUTPUT identity, never the original input.
            let (_, _, first) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1 {
                    input0: Some((output_word, 1)),
                    input1: Some((0, 0)),
                    kem_result: Some((0xC001, 1)),
                    ..ShapedS1::shaped(consume_name, CkRv::OK.0, 0x17, consume_capture)
                },
            );
            let first_refs = referenced_effects(&first);
            assert_eq!(first_refs.len(), 1, "the first use joins exactly once");
            match &first_refs[0] {
                crate::semantics_objects::ObjectEffect::Referenced { object, .. } => {
                    assert_eq!(
                        object.as_u64(),
                        output_id,
                        "the later use joins the minted output, not the input"
                    );
                }
                other => panic!("expected a Referenced effect, got {other:?}"),
            }
            let snap1 = commit(1, &[&staging], &scene.model.project(), &keyuse);
            let unknown1 = unknown_metadata_rows(&snap1);
            assert!(
                unknown1.contains(&(category, 1)),
                "first use of the output rows under unknown metadata: {unknown1:?}"
            );
            assert!(
                snap1
                    .key_operations
                    .iter()
                    .all(|row| row.metadata_at_use == "unknown"),
                "nothing is labelled yet"
            );
            let receipts1 = direct_receipts(&sink);
            // GET on the output, then a second use of that same
            // output: generic-secret stays unknown under M2; AES
            // qualifies only this subsequent use.
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1 {
                    input0: Some((output_word, 1)),
                    getattr_cells: cells,
                    ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
                },
            );
            let (_, _, second) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1 {
                    input0: Some((output_word, 1)),
                    input1: Some((0, 0)),
                    kem_result: Some((0xC002, 1)),
                    ..ShapedS1::shaped(consume_name, CkRv::OK.0, 0x17, consume_capture)
                },
            );
            let second_refs = referenced_effects(&second);
            assert_eq!(second_refs.len(), 1);
            match &second_refs[0] {
                crate::semantics_objects::ObjectEffect::Referenced { object, .. } => {
                    assert_eq!(
                        object.as_u64(),
                        output_id,
                        "the second use joins the output"
                    );
                }
                other => panic!("expected a Referenced effect, got {other:?}"),
            }
            let snap2 = commit(2, &[&staging], &scene.model.project(), &keyuse);
            let unknown2 = unknown_metadata_rows(&snap2);
            let labelled: Vec<_> = snap2
                .key_operations
                .iter()
                .filter(|row| row.metadata_at_use != "unknown")
                .collect();
            assert!(
                unknown2.contains(&(category, 1)),
                "the earlier unknown-metadata row stands untouched: {unknown2:?}"
            );
            assert_eq!(labelled.len(), 1, "exactly the qualified use labels");
            let row = labelled[0];
            assert_eq!(row.category, category);
            assert_eq!(row.role, role);
            assert_eq!(row.metadata_at_use, expected);
            assert_eq!(row.completed, 1);
            let receipts2 = direct_receipts(&sink);
            assert!(
                receipts2.len() > receipts1.len(),
                "later drives append receipts"
            );
            assert_eq!(
                receipts2[..receipts1.len()],
                receipts1,
                "earlier receipt snapshots never change"
            );
        }
    }
}

/// Item 19: the KEM link proof. Wire bytes drive the real
/// BEGIN/END→seal→reducer→commit chain: references equal receipts
/// (positive observation only), receipts bind to their own call,
/// repeated terminals contradict without double count, and row
/// pressure stays bounded with no invented keys.
#[test]
fn key_operation_kem_wire_to_commit_link() {
    // Mixed scene: two qualified uses, one query, one failure.
    // References and receipts agree exactly; every terminal lands
    // in its own summary while the query lands nowhere.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let mut referenced_total = 0;
    for call in [
        ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
        ShapedS1::shaped("C_DecapsulateKey", CkRv::OK.0, 0x17, kem_decap_capture()),
        ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_query_capture()),
        ShapedS1 {
            kem_result: Some((0, 7)),
            ..ShapedS1::shaped(
                "C_EncapsulateKey",
                CkRv::BUFFER_TOO_SMALL.0,
                0x17,
                kem_encap_capture(),
            )
        },
    ] {
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &call,
        );
        referenced_total += referenced_effects(&success).len();
    }
    // Positive observation only: two references, two receipts, no
    // receipt for the query or the failure.
    assert_eq!(referenced_total, 2);
    assert_eq!(direct_receipts(&sink).len(), 2);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let mut rows = unknown_metadata_rows(&committed);
    rows.sort();
    assert_eq!(
        rows,
        vec![("decapsulate", 1), ("encapsulate", 1)],
        "the two qualified uses row under unknown metadata"
    );
    assert_eq!(committed.key_operations.len(), 2, "no invented label");
    let mut unknown: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed))
        .collect();
    unknown.sort();
    assert!(
        unknown.is_empty(),
        "the query is no terminal and partitions no row: {unknown:?}"
    );
    let creations: Vec<_> = committed
        .objects
        .iter()
        .filter_map(|row| row.creation)
        .collect();
    assert_eq!(creations.len(), 3, "create plus two KEM outputs");
    // Receipts bind to their own call only: distinct inputs stay
    // distinct across sequential terminals.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    const OTHER_KEY: u64 = 0xC0C0_C0C0_C0C0_C0C0;
    let other = ShapedS1 {
        result: Some(OTHER_KEY),
        ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &other,
    );
    for input in [CREATED_KEY, OTHER_KEY] {
        let kem = ShapedS1 {
            input0: Some((input, 1)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        };
        drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &kem,
        );
    }
    let directs: Vec<_> = sink
        .iter()
        .filter_map(|effect| match effect {
            OperationEffect::DirectCompleted { key_receipts, .. } => Some(key_receipts.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(directs.len(), 2, "one terminal per call");
    assert_eq!(directs[0].len(), 1);
    assert_eq!(directs[1].len(), 1);
    assert_ne!(
        directs[0][0].key, directs[1][0].key,
        "each receipt names its own call's input"
    );
    // Repeated terminals contradict: no double count is possible.
    let mut scene = JointScene::new();
    let kem = ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture());
    let admitted = admit_call_input(&mut scene, &kem);
    let begin = scene.paired_begins[&admitted.h0_ordinal()];
    assert_eq!(
        scene.ingest(&begin),
        crate::semantics_objects::journal::JournalDisposition::BeginAdmitted
    );
    let end = end_for_call(&begin, &kem);
    assert_eq!(
        scene.ingest(&end),
        crate::semantics_objects::journal::JournalDisposition::EndStaged
    );
    assert_eq!(
        scene.ingest(&end),
        crate::semantics_objects::journal::JournalDisposition::Contradiction(
            crate::semantics_objects::journal::JournalContradiction::DuplicateTerminal
        )
    );
    // Row pressure: thirty alternating KEM operations stay bounded
    // with exact aggregates and no invented keys.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    for round in 0..30u64 {
        let output = 0xE000_0000_0000_0000u64 | (round + 1);
        let (name, capture) = if round % 2 == 0 {
            ("C_EncapsulateKey", kem_encap_capture())
        } else {
            ("C_DecapsulateKey", kem_decap_capture())
        };
        let kem = ShapedS1 {
            kem_result: Some((output, 1)),
            ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture)
        };
        drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &kem,
        );
    }
    assert_eq!(direct_receipts(&sink).len(), 30);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let total: Vec<(&str, u64)> = ["decapsulate", "encapsulate"]
        .into_iter()
        .map(|category| {
            (
                category,
                unknown_metadata_rows(&committed)
                    .iter()
                    .filter(|(row, _)| *row == category)
                    .map(|(_, completed)| completed)
                    .sum(),
            )
        })
        .collect();
    assert_eq!(
        total,
        vec![("decapsulate", 15), ("encapsulate", 15)],
        "every proved use rows under unknown metadata, none invented"
    );
    assert!(committed.unknown_key_operations.is_empty());
    assert_eq!(committed.objects.len(), 31, "create plus thirty outputs");
    assert!(
        committed.objects.len() <= crate::semantics_objects::ObjectLimits::policy().object_records,
        "bounded object rows"
    );
}
