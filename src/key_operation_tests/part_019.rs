
/// Item 12 (async negative): a PENDING KEM encap drives a real
/// GetID -> Join -> Complete attempt through the live S1 async
/// machinery — the completion replays the KEM origin — yet the
/// object-side deferred ticket redeems to nothing: KEM freezes
/// neither its input nor its output, the retry is idempotent, and
/// the later OK quantum carries no pending residue. A pending sign
/// twin proves the same machinery completes non-KEM calls
/// identically; a pending wrap twin proves non-KEM flows freeze
/// their settled input. Repeat and stale completions have no
/// additional effect.
#[test]
fn key_operation_kem_pending_getid_join_complete_is_negative() {
    // Object side: the live input, then a PENDING encap quantum
    // through the production seal.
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
    let (_, _, pending_success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0, 0)),
            kem_result: Some((0, 7)),
            ..ShapedS1::shaped(
                "C_EncapsulateKey",
                CkRv::PENDING.0,
                0x17,
                kem_encap_capture(),
            )
        },
    );
    let ticket = pending_success
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            crate::semantics_objects::ObjectEffect::DeferredMinted { call, .. } => Some(*call),
            _ => None,
        })
        .expect("the PENDING seal mints a deferred ticket");
    // S1 side: the same PENDING encap completes through live async.
    let target = crate::kinds::function_id("C_EncapsulateKey").unwrap();
    let mut edge = EdgeSemantics::default();
    let mut async_sink = Vec::new();
    feed(
        &mut edge,
        &mut async_sink,
        &call("C_OpenSession", 7, CkRv::OK.0, 90),
    );
    feed(
        &mut edge,
        &mut async_sink,
        &call("C_EncapsulateKey", 7, CkRv::PENDING.0, 100),
    );
    feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncGetID", 7, target, 42, 110),
    );
    feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncJoin", 7, target, 42, 120),
    );
    let effects = feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncComplete", 7, target, 0, 150),
    );
    assert_eq!(effects.len(), 1, "the KEM completion replays its origin");
    match &effects[0] {
        OperationEffect::DirectCompleted {
            category, origin, ..
        } => {
            assert_eq!(*category, "encapsulate");
            assert_eq!(
                (origin.function.as_str(), origin.session, origin.ts_ns),
                ("C_EncapsulateKey", 7, 100),
                "the replay carries the original KEM call"
            );
        }
        other => panic!("expected DirectCompleted, got {other:?}"),
    }
    assert_eq!(
        (edge.started(), edge.completed()),
        (1, 1),
        "S1 async is live for KEM targets"
    );
    // Non-KEM twin on the same machinery: a pending sign init
    // completes identically.
    let sign_target = sign_init_target();
    feed(
        &mut edge,
        &mut async_sink,
        &call("C_OpenSession", 8, CkRv::OK.0, 160),
    );
    feed(&mut edge, &mut async_sink, &pending_init(8, 170));
    feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncGetID", 8, sign_target, 43, 180),
    );
    let sign_effects = feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncComplete", 8, sign_target, 0, 190),
    );
    assert_eq!(sign_effects.len(), 1, "the sign twin replays too");
    assert_eq!(edge.started(), 2);
    assert_eq!(edge.completed(), 1, "the sign twin opens a machine");
    // Object side: the live session holds the ticket, but KEM
    // freezes nothing — the redemption resolves neither the input
    // nor the output — and the retry is idempotent.
    let redeemed = scene
        .model
        .redeem_deferred(ticket)
        .expect("the live session holds the PENDING ticket");
    assert!(
        redeemed.effects.is_empty(),
        "KEM freezes nothing: no input reference, no output"
    );
    assert!(
        scene.model.redeem_deferred(ticket).is_none(),
        "the retry redeems nothing: the record is consumed"
    );
    // Causal control: the same PENDING flow for a non-KEM direct
    // op freezes its settled input — only KEM voids the freeze.
    let mut wscene = JointScene::new();
    let wbootstrap = wscene.bootstrap();
    let mut wstaging = JointStaging::select_joint(Some(&wbootstrap));
    let mut wjoint = EdgeSemantics::default();
    let mut wkeyuse = KeyUseReducer::new();
    let mut wsink = Vec::new();
    drive_quantum(
        &mut wscene,
        &mut wstaging,
        &mut wjoint,
        &mut wkeyuse,
        &mut wsink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let winput_id = commit(1, &[&wstaging], &wscene.model.project(), &wkeyuse)
        .objects
        .iter()
        .find(|row| row.creation == Some("create"))
        .expect("the wrap scene publishes its input")
        .object;
    drive_quantum(
        &mut wscene,
        &mut wstaging,
        &mut wjoint,
        &mut wkeyuse,
        &mut wsink,
        &ShapedS1 {
            result: Some(0x7173),
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let winput1_id = commit(1, &[&wstaging], &wscene.model.project(), &wkeyuse)
        .objects
        .iter()
        .filter(|row| row.creation == Some("create"))
        .map(|row| row.object)
        .find(|id| *id != winput_id)
        .expect("the wrap scene publishes its second input");
    let (_, _, wpending) = drive_kem_quantum(
        &mut wscene,
        &mut wstaging,
        &mut wjoint,
        &mut wkeyuse,
        &mut wsink,
        &ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0x7173, 1)),
            ..ShapedS1::shaped("C_WrapKey", CkRv::PENDING.0, RSA_PKCS, init_capture())
        },
    );
    let wticket = wpending
        .effects
        .effects
        .iter()
        .find_map(|effect| match effect {
            crate::semantics_objects::ObjectEffect::DeferredMinted { call, .. } => Some(*call),
            _ => None,
        })
        .expect("the PENDING wrap seals a deferred ticket");
    let wredeemed = wscene
        .model
        .redeem_deferred(wticket)
        .expect("the live session holds the wrap ticket");
    assert_eq!(
        wredeemed.effects.len(),
        2,
        "the non-KEM freeze resolves both settled inputs"
    );
    for (effect, (ordinal, id)) in wredeemed
        .effects
        .iter()
        .zip([(0u8, winput_id), (1u8, winput1_id)])
    {
        match effect {
            crate::semantics_objects::ObjectEffect::Referenced { object, input, .. } => {
                assert_eq!(input, &Some(ordinal));
                assert_eq!(object.as_u64(), id);
            }
            other => panic!("expected the frozen input reference, got {other:?}"),
        }
    }
    let pending_view = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(
        pending_view
            .objects
            .iter()
            .all(|row| row.creation != Some("encapsulate")),
        "the PENDING quantum publishes no KEM output"
    );
    // The later OK quantum joins the live input (not a pending
    // artifact) and publishes exactly one output.
    let (_, _, ok_success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0, 0)),
            kem_result: Some((0x7000, 1)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        },
    );
    let refs = referenced_effects(&ok_success);
    assert_eq!(refs.len(), 1, "the OK use joins exactly once");
    match &refs[0] {
        crate::semantics_objects::ObjectEffect::Referenced { object, input, .. } => {
            assert_eq!(input, &Some(0), "the OK use joins positionally");
            assert_eq!(
                object.as_u64(),
                input_id,
                "the OK use joins the live input, not a pending artifact"
            );
        }
        other => panic!("expected a Referenced effect, got {other:?}"),
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        committed
            .objects
            .iter()
            .filter(|row| row.creation == Some("encapsulate"))
            .count(),
        1,
        "exactly the OK output publishes"
    );
    // Repeat/stale completion has no additional effect: no pending
    // remains, so the replay neither emits nor counts, the consumed
    // ticket still redeems nothing, and no new KEM row publishes.
    let (started_before, completed_before) = (edge.started(), edge.completed());
    let repeat = feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncComplete", 7, target, 0, 200),
    );
    assert!(repeat.is_empty(), "repeat completion emits nothing");
    let decap_target = crate::kinds::function_id("C_DecapsulateKey").unwrap();
    let stale = feed(
        &mut edge,
        &mut async_sink,
        &async_control("C_AsyncComplete", 7, decap_target, 0, 210),
    );
    assert!(stale.is_empty(), "stale completion emits nothing");
    assert_eq!(
        (edge.started(), edge.completed()),
        (started_before, completed_before),
        "repeat/stale completions count nothing"
    );
    assert!(
        scene.model.redeem_deferred(ticket).is_none(),
        "the consumed ticket still redeems nothing"
    );
    let recommitted = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        recommitted
            .objects
            .iter()
            .filter(|row| row.creation == Some("encapsulate"))
            .count(),
        1,
        "no new KEM row from repeat/stale completion"
    );
}

/// Item 14 (row + publication pressure): KEM operations account
/// through the same owner census as every other operation — 1000
/// H8Open plus 24 genuine KEM raw quants (collected through the
/// owner's adapter, each joined by its staged payload) fill the 1024
/// census; at capacity the sourced N15 mint joins through the owner
/// while the sourceless mint refuses Full allocating nothing. No KEM
/// bypass of pressure accounting exists. KEM-bearing revisions then
/// run the publication gate: the byte limit admits, stales the
/// retained KEM rows intact, or yields the pre-reserved negative.
/// (The generic gate mechanics are the publication neighbor's; here
/// only KEM rows ride the gate.)
#[test]
fn key_operation_kem_actual_row_and_publication_pressure() {
    use crate::attach::SessionDrainProducers;
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
    use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, SemanticResourcePool};
    use crate::semantics_objects::journal::LedgerRefusal;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawJointQuantum};

    let rows = publish_object_descriptors();
    assert!(verify_object_descriptors(&rows));
    let domain = NativeDomainId::mint();
    let events = EventsDomain::test_standin(0xf202);
    let producers = SessionDrainProducers::test_pair(domain, events.clone());
    let pool = SemanticResourcePool::default();
    let base = pool.snapshot().charged_bytes;
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let fault = SteadyFaultCell(7);
    owner
        .ledger_mut()
        .charge_h8open(0, 8)
        .expect("H8Open charges");
    let pool_after_first = pool.snapshot().charged_bytes;
    let table_prepay = pool_after_first - base - (8 + OWNED_ALLOCATION_PADDING);
    assert!(table_prepay > 0, "the first charge prepays the table");
    for ordinal in 1..4072 {
        owner
            .ledger_mut()
            .charge_h8open(ordinal, 8)
            .expect("H8Open charges");
    }
    assert_eq!(owner.ledger().census(), 4072);
    let mut staged_origins = Vec::new();
    for sequence in 1..=24u64 {
        let pool_before_quantum = pool.snapshot().charged_bytes;
        let kem = ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0, 0)),
            kem_result: Some((0x7000 + sequence, 1)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        };
        let begin = begin_bytes_shaped(
            1,
            sequence,
            function_id("C_EncapsulateKey"),
            0,
            (COOKIE, EXEC),
            SESSION,
            0x17,
            kem_encap_capture(),
            kem.input0,
            kem.input1,
            kem.flags,
        );
        let end = end_bytes_kem(&begin, OBJECT_ACTION_ENCAPSULATE, &kem);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
            events.clone(),
        );
        let origin = {
            let quantum = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                2,
                &fault,
                &producers,
                |bytes| pool.reserve(bytes),
                owner.adapter_mut(),
            )
            .expect("a genuine KEM quantum collects through the owner's adapter");
            let (h0, _) = quantum
                .h0_input(producers.native_domain(), 2)
                .expect("the completed quantum lends its H0 input");
            h0.iter()
                .find_map(|record| record.joint_resource)
                .expect("the completed END projects a genuine adapter origin")
        };
        let staged = owner
            .ledger_mut()
            .charge_collected(producers.native_domain(), sequence, 300, Some(&origin))
            .expect("the staged payload joins its raw KEM operation");
        staged_origins.push((sequence, staged));
        assert_eq!(
            pool.snapshot().charged_bytes - pool_before_quantum,
            OWNED_ALLOCATION_PADDING + (300 + OWNED_ALLOCATION_PADDING),
            "quantum {sequence} retains exactly its raw plus staged leases"
        );
    }
    assert_eq!(
        owner.ledger().census(),
        4096,
        "4072 H8Open plus 24 joined KEM raw operations fill the census"
    );
    assert_eq!(owner.ledger().staged(), 24);
    let (ticket, source) = &staged_origins[0];
    let assoc = owner
        .ledger_mut()
        .mint_keyassoc_from_stage(24, Some(source))
        .expect("at-capacity N15 mint joins through the owner");
    assert_eq!(owner.ledger().census(), 4096, "the join keeps census flat");
    owner
        .ledger_mut()
        .release_collected(producers.native_domain(), *ticket);
    owner.ledger_mut().release_keyassoc(assoc);
    let pool_before_refusal = pool.snapshot().charged_bytes;
    let bytes_before_refusal = owner.ledger().charged_bytes();
    let (result, peak, allocs, requested) =
        crate::test_alloc::counted_peak_during(|| owner.ledger_mut().mint_keyassoc(24));
    assert!(
        matches!(result, Err(LedgerRefusal::Full)),
        "a sourceless mint at capacity refuses Full"
    );
    assert!(!peak.incomplete);
    assert_eq!((peak.live_bytes, peak.peak_bytes), (0, 0));
    assert_eq!((allocs, requested), (0, 0));
    assert_eq!(owner.ledger().census(), 4096);
    assert_eq!(owner.ledger().charged_bytes(), bytes_before_refusal);
    assert_eq!(
        pool.snapshot().charged_bytes,
        pool_before_refusal,
        "the refused mint moves no pool bytes"
    );
    // KEM revisions ride the publication gate: one mint, then a
    // second mint in the same scene for a genuinely bigger revision.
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
        &ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0, 0)),
            kem_result: Some((0x7000, 1)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        },
    );
    let r1 = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        r1.objects
            .iter()
            .filter(|row| row.creation == Some("encapsulate"))
            .count(),
        1,
        "r1 carries its KEM row"
    );
    drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0, 0)),
            kem_result: Some((0x7001, 1)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        },
    );
    let r2 = commit(2, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        r2.objects
            .iter()
            .filter(|row| row.creation == Some("encapsulate"))
            .count(),
        2,
        "r2 carries both KEM rows"
    );
    assert!(
        r2.budgets.encoded_bytes > r1.budgets.encoded_bytes,
        "the second KEM revision is genuinely bigger"
    );
    let mut limited = crate::key_operation_projection::ObservationPublisher::with_byte_limit(
        r1.budgets.encoded_bytes,
    );
    assert_eq!(limited.publish(r1.clone()).revision, 1);
    assert_eq!(
        limited.publication().unwrap().status,
        crate::key_operation_projection::ObsStatus::Populated
    );
    let stale = limited.publish(r2.clone());
    assert_eq!(
        stale.status,
        crate::key_operation_projection::ObsStatus::Stale
    );
    assert_eq!(stale.reason, "publication_budget_exhausted");
    assert_eq!(
        stale.revision, 1,
        "the retained revision, not the refused one"
    );
    assert_eq!(stale.objects, r1.objects, "KEM rows survive intact");
    assert_eq!(stale.key_operations, r1.key_operations);
    assert_eq!(stale.budgets, r1.budgets, "budgets keep content state");
    // An over-budget first KEM publication yields the pre-reserved
    // negative: unavailable + cause, no rows, no big allocation.
    let mut starved = crate::key_operation_projection::ObservationPublisher::with_byte_limit(10);
    let negative = starved.publish(r1.clone());
    assert_eq!(
        negative.status,
        crate::key_operation_projection::ObsStatus::Unavailable
    );
    assert_eq!(negative.reason, "publication_budget_exhausted");
    assert_eq!(negative.revision, 1);
    assert!(negative.key_operations.is_empty() && negative.objects.is_empty());
    assert!(negative.budgets.encoded_bytes < r1.budgets.encoded_bytes);
}

/// Item 20 (contracts audit): v1 tables and the v1 schema stay
/// frozen; v2 adds exactly the KEM role/creation labels; metadata
/// stays at 12; the native and canary action ranges match the wire.
#[test]
fn key_operation_kem_contracts_audit() {
    use crate::key_operation_projection::contract::*;
    // Roles 6→8, creations 6→8, metadata pinned at 12 under M2.
    assert_eq!(ROLE_LABELS.len(), 6);
    assert_eq!(ROLE_LABELS_V2.len(), 8);
    assert_eq!(
        ROLE_LABELS_V2,
        [
            "key",
            "wrapping_key",
            "wrapped_object",
            "unwrapping_key",
            "base_key",
            "encapsulation_key",
            "decapsulation_key",
            "other",
        ]
    );
    assert_eq!(CREATION_LABELS.len(), 6);
    assert_eq!(CREATION_LABELS_V2.len(), 8);
    assert_eq!(
        CREATION_LABELS_V2,
        [
            "create",
            "copy",
            "generate",
            "generate_pair",
            "derive",
            "unwrap",
            "encapsulate",
            "decapsulate",
        ]
    );
    assert_eq!(METADATA_LABELS.len(), 12);
    // v1 schema: frozen, no KEM labels, version 1.
    let v1: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string("docs/schema/inventory-v1-object-observations.schema.json")
            .expect("v1 schema reads"),
    )
    .expect("v1 schema parses");
    assert_eq!(v1["properties"]["version"]["const"], 1);
    let v1_roles = v1["$defs"]["role"]["enum"]
        .as_array()
        .expect("v1 role enum");
    assert_eq!(v1_roles.len(), 6);
    assert!(
        !v1_roles.iter().any(|label| label
            .as_str()
            .is_some_and(|label| label.contains("capsulat"))),
        "v1 roles exclude KEM"
    );
    let v1_creations = v1["$defs"]["object_row"]["properties"]["creation"]["enum"]
        .as_array()
        .expect("v1 creation enum");
    assert!(
        !v1_creations.iter().any(|label| label
            .as_str()
            .is_some_and(|label| label.contains("capsulat"))),
        "v1 creations exclude KEM"
    );
    // v2 schema: version 2, v1 plus exactly the KEM labels.
    let v2: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string("docs/schema/inventory-v1-object-observations-v2.schema.json")
            .expect("v2 schema reads"),
    )
    .expect("v2 schema parses");
    assert_eq!(v2["properties"]["version"]["const"], 2);
    let v2_roles = v2["$defs"]["role"]["enum"]
        .as_array()
        .expect("v2 role enum");
    assert_eq!(
        v2_roles
            .iter()
            .filter_map(|label| label.as_str())
            .collect::<Vec<_>>(),
        ROLE_LABELS_V2,
    );
    let v2_creations = v2["$defs"]["object_row"]["properties"]["creation"]["enum"]
        .as_array()
        .expect("v2 creation enum");
    assert_eq!(v2_creations.len(), 9, "8 creations plus null");
    // Native and canary action ranges match the wire exactly.
    let header =
        std::fs::read_to_string("crates/ebpf/native/task_owner.h").expect("native header reads");
    let define = "#define OBJECT_ACTION_MAX";
    let line = header
        .lines()
        .find(|line| line.starts_with(define))
        .expect("native action max");
    let native: u8 = line[define.len()..]
        .trim()
        .trim_end_matches('U')
        .trim()
        .parse()
        .expect("native max parses");
    assert_eq!(native, p11scope_ebpf_common::object_wire::OBJECT_ACTION_MAX);
    assert_eq!(p11scope_ebpf_common::object_wire::OBJECT_ACTION_MAX, 14);
    let canary =
        std::fs::read_to_string("scripts/check-canary-evidence.py").expect("canary script reads");
    let binding = "OBJECT_ACTION_MAX = ";
    let line = canary
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(binding))
        .expect("canary action max");
    let script: u8 = line[binding.len()..].trim().parse().expect("canary parses");
    assert_eq!(script, 14);
}

// ==================== Checkbox 5: ledger, PQC, measurement ====================

/// H9-§4: KEM endpoints are modeled (packet 6.07c stages and joins
/// them), while receipt-less S1Only-direct execution with real PQC
/// mechanism ids still partitions `role_unavailable` with S1
/// mechanism activity qualified separately: S1 mechanism counters
/// and outcomes advance unchanged, and the projection carries no
/// proved rows and no invented object facts.
#[test]
fn key_operation_pqc_matrix_negative() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::semantics_key_use::StagingRefusal;

    // KEM stages now that object descriptors exist; the still-negative
    // authenticated wrap keeps the explicit Unsealable control.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    for (n, name) in ["C_EncapsulateKey", "C_DecapsulateKey"]
        .into_iter()
        .enumerate()
    {
        let fid = crate::kinds::function_id(name).unwrap();
        assert_eq!(
            crate::semantics_objects::journal::endpoint_class(fid),
            Some(crate::semantics_objects::journal::EndpointClass::ModeledAffecting),
            "{name} is modeled"
        );
        let facts = op(name, 9, 700_000 + n as u64);
        let origin = EffectOrigin::from(&facts);
        assert_eq!(
            staging.stage(facts, origin, 100 + n as u64, scene.adapter.ledger_mut()),
            Ok(()),
            "{name} stages"
        );
    }
    let auth_wrap = crate::kinds::function_id("C_WrapKeyAuthenticated").unwrap();
    assert_eq!(
        crate::semantics_objects::journal::endpoint_class(auth_wrap),
        Some(crate::semantics_objects::journal::EndpointClass::NegativeOnlyAffecting),
        "authenticated wrap withholds proof: absent prerequisite, explicit"
    );
    let facts = op("C_WrapKeyAuthenticated", 9, 700_010);
    let origin = EffectOrigin::from(&facts);
    assert_eq!(
        staging.stage(facts, origin, 110, scene.adapter.ledger_mut()),
        Err(StagingRefusal::Unsealable),
        "authenticated wrap is explicitly unstageable"
    );

    // S1Only-direct execution with real PQC mechanism ids: S1
    // mechanism activity advances; the key side reports role
    // unavailable (KEM) and not-applicable (PQC key generation).
    const CKM_ML_KEM: u64 = 0x17;
    const CKM_ML_KEM_KEY_PAIR_GEN: u64 = 0x0F;
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(4);
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    for (name, mechanism, ts) in [
        ("C_EncapsulateKey", CKM_ML_KEM, 700_000u64),
        ("C_DecapsulateKey", CKM_ML_KEM, 700_001),
        ("C_GenerateKeyPair", CKM_ML_KEM_KEY_PAIR_GEN, 700_002),
    ] {
        let mut call = op(name, 9, ts);
        call.mechanism = mechanism;
        call.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
        for effect in feed(&mut edge, &mut sink, &call) {
            keyuse.observe_effect_from_stage(instance, &effect, Some(&mut assoc_ledger), None, None);
        }
    }
    assert_eq!(
        (edge.started(), edge.completed()),
        (3, 3),
        "S1 outcomes unchanged"
    );
    assert_eq!(edge.failed(), 0);
    // S1 mechanism activity is qualified separately at the effect
    // level (direct calls attribute no machine-bound mechanism row):
    // the PQC ids flow through S1 effects into key-use rows, while
    // the projection contract stays mechanism-free.
    let mut direct_mechs: Vec<_> = sink
        .iter()
        .filter_map(|effect| match effect {
            OperationEffect::DirectCompleted { mechanism, .. } => Some(*mechanism),
            _ => None,
        })
        .collect();
    direct_mechs.sort();
    assert_eq!(
        direct_mechs,
        vec![
            Some(CKM_ML_KEM_KEY_PAIR_GEN),
            Some(CKM_ML_KEM),
            Some(CKM_ML_KEM)
        ]
    );
    // Aggregates carry no mechanism dimension (H9 §81: mechanism
    // stays S1 provenance): KEM activity rows unknown-key with the
    // role-unavailable reason, generation without a key role.
    assert!(keyuse.aggregates().is_empty(), "no KEM proved bucket");
    let s1only = JointStaging::select_s1_only();
    let committed = commit(1, &[&s1only], &scene.model.project(), &keyuse);
    // Ruled contract: retained rows with no live Joint feed report
    // partial with the named live_joint_feed_absent reason, never
    // unavailable (owner "data always" + "partial, never stop").
    assert_eq!(committed.status, ObsStatus::Partial);
    assert_eq!(committed.reason, "live_joint_feed_absent");
    assert!(committed.key_operations.is_empty(), "no KEM proved rows");
    assert!(committed.objects.is_empty(), "no KEM object read invented");
    let mut reasons: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed))
        .collect();
    reasons.sort();
    assert_eq!(
        reasons,
        vec![
            ("decapsulate", "role_unavailable", 1),
            ("encapsulate", "role_unavailable", 1),
            ("generate_key_pair", "not_applicable", 1),
        ]
    );
}

/// Unique scratch roots for fixture processes (parallel-safe).
static SCRATCH_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Probe the RSA ledger prerequisites: gcc, SoftHSM tool + module,
/// and a real `pkcs11.h` (system/`PKCS11_HEADER_DIR`/cryptoki-sys
/// vendor). Returns the missing pieces (empty = runnable).
fn ledger_prerequisites() -> Vec<String> {
    let mut missing = Vec::new();
    for tool in ["gcc", "softhsm2-util"] {
        let found = std::env::var_os("PATH")
            .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(tool).is_file()));
        if !found {
            missing.push(tool.to_string());
        }
    }
    let module = [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ]
    .into_iter()
    .find(|path| std::path::Path::new(path).is_file());
    if module.is_none() {
        missing.push("libsofthsm2.so".to_string());
    }
    if pkcs11_header_dir().is_none() {
        missing.push("pkcs11.h".to_string());
    }
    missing
}

/// The directory containing a real `pkcs11.h`, mirroring the Python
/// driver's discovery (explicit env wins, cryptoki-sys vendor
/// header is the sanctioned fallback).
fn pkcs11_header_dir() -> Option<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("PKCS11_HEADER_DIR") {
        let dir = std::path::PathBuf::from(dir);
        if dir.join("pkcs11.h").is_file() {
            return Some(dir);
        }
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    let registry = home.join(".cargo/registry/src");
    let mut vendors: Vec<_> = std::fs::read_dir(&registry)
        .ok()?
        .flatten()
        .flat_map(|index| {
            std::fs::read_dir(index.path())
                .into_iter()
                .flatten()
                .flatten()
        })
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("cryptoki-sys-") {
                return None;
            }
            let dir = entry.path().join("vendor");
            dir.join("pkcs11.h").is_file().then_some(dir)
        })
        .collect();
    vendors.sort();
    vendors.into_iter().next()
}
