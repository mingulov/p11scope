
/// Fix round 4 (t3 I1): a query-only Edwards key — first observed,
/// its type established by a query, its curve never queried — stays
/// unlabeled with null curve reasons: the curve reason needs a
/// created object whose own template was seen. The section stays v1.
#[test]
fn key_operation_newsite_query_only_edwards_carries_no_curve_reason() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const UNQUERIED_KEY: u64 = 0xD1D1_D1D1_D1D1_D1D1;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut query = ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, query_capture());
    query.input0 = Some((UNQUERIED_KEY, 1));
    query.getattr_cells = vec![(2u8, 1u8, 0x40)];
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &query,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION,
        "a query-only key without a curve stays v1"
    );
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 1, "section v1");
    let object = &committed.objects[0];
    assert_eq!(object.origin, "first_observed");
    assert_eq!(object.label, None, "no curve, no label");
    assert_eq!(object.established.key_type.scalar, Some(0x40));
    assert_eq!(
        object.established.key_type.source,
        Some("query"),
        "the type came from a query, not a creation"
    );
    assert_eq!(object.requested.ec_params.reason, None);
    assert_eq!(
        object.established.ec_params.reason, None,
        "an unqueried curve on a query-only key names no reason"
    );
}

/// Fix round 4 (t3 I1): the private half of a `C_GenerateKeyPair`
/// carries no curve reason — `CKA_EC_PARAMS` lives in the public
/// template, so its absence from the private half's own template
/// says nothing about usability. The public half still labels.
#[test]
fn key_operation_newsite_generate_pair_private_carries_no_curve_reason() {
    use crate::key_operation_projection::object_observations_json;
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_key_use::KeyUseReducer;
    const PUBLIC_KEY: u64 = 0xD2D2_D2D2_D2D2_D2D2;
    const PRIVATE_KEY: u64 = 0xD3D3_D3D3_D3D3_D3D3;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut pair = ShapedS1::shaped("C_GenerateKeyPair", CkRv::OK.0, 0, 0);
    pair.request_cells = vec![(1u8, 1u8, 2u16), (2u8, 1u8, 0x41), (6u8, 1u8, 4u16)];
    pair.request_cells_1 = vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x41)];
    pair.pair_results = Some((PUBLIC_KEY, PRIVATE_KEY));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &pair,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.objects.len(), 2, "both halves project");
    let public = committed
        .objects
        .iter()
        .find(|row| row.established.class.scalar == Some(2))
        .expect("the public half projects");
    assert_eq!(public.origin, "created");
    assert_eq!(
        public.label,
        Some("x25519"),
        "the public half labels from its own template"
    );
    let private = committed
        .objects
        .iter()
        .find(|row| row.established.class.scalar == Some(3))
        .expect("the private half projects");
    assert_eq!(private.origin, "created");
    assert_eq!(private.established.key_type.scalar, Some(0x41));
    assert_eq!(
        private.established.key_type.source,
        Some("creation_success"),
        "the private half's own template promoted"
    );
    assert_eq!(private.label, None, "no curve on the private half");
    assert_eq!(private.requested.ec_params.reason, None);
    assert_eq!(
        private.established.ec_params.reason, None,
        "the private half names no curve reason"
    );
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6, "the public label trips v6");
}

/// Fix round 5 (I1 residual): a `C_UnwrapKey` creation carries no
/// unestablished-curve reason — unwrap templates for
/// Edwards/Montgomery private keys carry `CKA_KEY_TYPE` but must
/// not carry `CKA_EC_PARAMS`, so the absent curve says nothing
/// about usability (controller KEYMETA-T1 fix4 ruling 2026-11-16:
/// the reason is for `C_CreateObject` and the public half of
/// `C_GenerateKeyPair` only).
#[test]
fn key_operation_newsite_unwrap_carries_no_unestablished_curve_reason() {
    use crate::key_operation_projection::object_observations_json;
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_key_use::KeyUseReducer;
    const UNWRAPPED_KEY: u64 = 0xD4D4_D4D4_D4D4_D4D4;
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
    let mut unwrap = ShapedS1::shaped("C_UnwrapKey", CkRv::OK.0, 0, 0);
    unwrap.input0 = Some((CREATED_KEY, 1));
    unwrap.request_cells = vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x41)];
    unwrap.unwrap_result = Some(UNWRAPPED_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &unwrap,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let unwrapped = committed
        .objects
        .iter()
        .find(|row| row.creation == Some("unwrap"))
        .expect("the unwrapped key projects");
    assert_eq!(unwrapped.origin, "created");
    assert_eq!(unwrapped.established.key_type.scalar, Some(0x41));
    assert_eq!(
        unwrapped.established.key_type.source,
        Some("creation_success"),
        "the unwrap template promoted its type"
    );
    assert_eq!(unwrapped.label, None, "no curve, no label");
    assert_eq!(unwrapped.requested.ec_params.reason, None);
    assert_eq!(
        unwrapped.established.ec_params.reason, None,
        "an unwrap template must not carry CKA_EC_PARAMS"
    );
    let section = object_observations_json(&committed);
    assert_eq!(
        section["version"], 6,
        "the promoted creation_success source trips v6"
    );
}

/// Fix round 5 (I1 residual): a `C_CopyObject` creation carries no
/// unestablished-curve reason — copy templates can only change
/// modifiable attributes, so the curve's absence from the copy's
/// own template says nothing about usability even once a query
/// establishes an Edwards/Montgomery type (controller KEYMETA-T1
/// fix4 ruling 2026-11-16).
#[test]
fn key_operation_newsite_copy_carries_no_unestablished_curve_reason() {
    use crate::key_operation_projection::object_observations_json;
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_key_use::KeyUseReducer;
    const COPIED_KEY: u64 = 0xD5D5_D5D5_D5D5_D5D5;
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
    let mut copy = ShapedS1::shaped("C_CopyObject", CkRv::OK.0, 0, 0);
    copy.input0 = Some((CREATED_KEY, 1));
    copy.request_cells = vec![(3u8, 1u8, 0u16)];
    copy.copy_result = Some(COPIED_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &copy,
    );
    let mut query = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x41)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    query.input0 = Some((COPIED_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &query,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let copied = committed
        .objects
        .iter()
        .find(|row| row.creation == Some("copy"))
        .expect("the copied key projects");
    assert_eq!(copied.origin, "created");
    assert_eq!(copied.established.key_type.scalar, Some(0x41));
    assert_eq!(
        copied.established.key_type.source,
        Some("query"),
        "the type came from a query, not the copy template"
    );
    assert_eq!(copied.label, None, "no curve, no label");
    assert_eq!(copied.requested.ec_params.reason, None);
    assert_eq!(
        copied.established.ec_params.reason, None,
        "a copy template cannot carry CKA_EC_PARAMS"
    );
    let section = object_observations_json(&committed);
    assert_eq!(
        section["version"], 1,
        "a query-established type without a curve stays v1"
    );
}

/// Fix round 4 (t3 M3): a creation template the probe only partly
/// read names `template partly read` on its unseen fields — never
/// the truncation reason (the first eight were not all captured)
/// and never the curve reason (the template was not seen).
#[test]
fn key_operation_newsite_partly_read_template_names_its_reason() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const PARTLY_READ: &str = "template partly read";
    // A header failure beside observed cells: the observed facts
    // promote, the unseen Montgomery curve names the partly-read
    // reason in both blocks — not the curve reason.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.request_cells = vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x41)];
    create.request_header_failure = true;
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V6,
        "the partly-read reason trips v6"
    );
    let section = object_observations_json(&committed);
    assert_eq!(
        section["objects"][0]["established"]["key_type"]["value"], 0x41,
        "the observed type still promotes"
    );
    for block in ["requested", "established"] {
        assert_eq!(
            section["objects"][0][block]["ec_params"]["status"], "unknown",
            "{block}: the curve stays unknown"
        );
        assert_eq!(
            section["objects"][0][block]["ec_params"]["reason"], PARTLY_READ,
            "{block}: the unseen curve names the partly-read reason"
        );
    }
    // A bare invalid span: every field stays unknown with the
    // partly-read reason.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.request_invalid_span = true;
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V6,
        "the invalid span trips v6"
    );
    let section = object_observations_json(&committed);
    for block in ["requested", "established"] {
        for field in [
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
            "parameter_set",
        ] {
            assert_eq!(
                section["objects"][0][block][field]["reason"], PARTLY_READ,
                "{block}.{field}: an unread span names the partly-read reason"
            );
        }
    }
    // Precedence: a truncated template with a header failure names
    // the partly-read reason on its unseen fields — the truncation
    // string would claim the first eight were captured.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.request_cells = vec![
        (1u8, 1u8, 2u16),
        (2u8, 1u8, 0x41),
        (3u8, 1u8, 0u16),
        (4u8, 1u8, 32u16),
        (6u8, 1u8, 4u16),
        (7u8, 1u8, 1u16),
        (1u8, 1u8, 2u16),
        (2u8, 1u8, 0x41),
    ];
    create.request_truncated = true;
    create.request_header_failure = true;
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let section = object_observations_json(&committed);
    assert!(
        !section["objects"][0]["label"].is_null(),
        "the observed cells still label"
    );
    for block in ["requested", "established"] {
        assert_eq!(
            section["objects"][0][block]["modulus_bits"]["reason"], PARTLY_READ,
            "{block}: truncation never wins over a read failure"
        );
    }
}

/// Fix round 3: a complete template with only an unclassifiable size
/// still trips v6 via the unsupported reason alone — no promotion,
/// no label, no source, no truncation. The reason never silently
/// drops below v6.
#[test]
fn key_operation_newsite_unsupported_value_alone_triggers_v6() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const UNSUPPORTED: &str = "template value outside approved finite set";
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
        &ShapedS1 {
            request_cells: vec![(4u8, 1u8, 100u16)],
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V6,
        "the unsupported reason alone trips v6"
    );
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    assert!(
        section["objects"][0]["label"].is_null(),
        "nothing labels without a promoted fact"
    );
    for block in ["requested", "established"] {
        assert_eq!(
            section["objects"][0][block]["value_len"]["status"], "unknown",
            "{block}: the unclassifiable size stays unknown"
        );
        assert_eq!(
            section["objects"][0][block]["value_len"]["reason"], UNSUPPORTED,
            "{block}: the seen size names the unsupported reason"
        );
        for field in [
            "class",
            "key_type",
            "token",
            "modulus_bits",
            "ec_params",
            "parameter_set",
        ] {
            assert!(
                section["objects"][0][block][field]["reason"].is_null(),
                "{block}.{field}: an absent kind on a complete template carries no reason"
            );
            assert!(
                section["objects"][0][block][field]["source"].is_null(),
                "{block}.{field}: nothing promotes, so no source exists"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Keymeta Task 3 (R1 RED): join + engine twins at the reducer, edge and
// seal seams. The GREEN commit implements the behavior; every twin
// below fails until then (stubs carry no inference).
// ---------------------------------------------------------------------------
use crate::keymeta::{CompletionEvidence, EvidenceTag, KeyFamily, LengthOutcome, SizeDetail};
use crate::semantics_key_use::{AggKey, InferredStatus, RowInference};
use crate::semantics_objects::{KeyLabel, KeyMetadataFlags, ObjectId};
use p11scope_ebpf_common::object_policy::SafeCurve;

/// One reducer-seam driver: the real edge reducer plus the real
/// key-use reducer, fed rebuilt effects carrying keymeta evidence
/// (the strip-receipts idiom: `OperationId` has no test constructor,
/// so ids come from real edge emissions).
struct KeymetaCtx {
    edge: EdgeSemantics,
    sink: Vec<OperationEffect>,
    keyuse: KeyUseReducer,
    ledger: StagingLedger,
    instance: crate::discovery::caller_registry::instance_input::RegistryInstanceId,
}

impl KeymetaCtx {
    fn new() -> Self {
        Self {
            edge: EdgeSemantics::default(),
            sink: Vec::new(),
            keyuse: KeyUseReducer::new(),
            ledger: StagingLedger::new(),
            instance:
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3),
        }
    }

    /// A context with an injected aggregate/park bound: parking and
    /// proving share the production capacity shape at a tight size,
    /// so a refused park that consumed a slot would surface as a
    /// capacity refusal or a missing proved row.
    fn with_capacity(capacity: usize) -> Self {
        Self {
            edge: EdgeSemantics::default(),
            sink: Vec::new(),
            keyuse: KeyUseReducer::with_capacity(capacity),
            ledger: StagingLedger::new(),
            instance:
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3),
        }
    }

    /// Harvest `count` REAL object ids by driving creates through a
    /// scene (H9 never mints ids from integers).
    fn object_ids(count: usize) -> Vec<ObjectId> {
        let mut scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&bootstrap));
        let mut edge = EdgeSemantics::default();
        let mut keyuse = KeyUseReducer::new();
        let mut sink = Vec::new();
        for _ in 0..count {
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut edge,
                &mut keyuse,
                &mut sink,
                &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
            );
        }
        scene
            .model
            .project()
            .objects
            .iter()
            .map(|view| view.id)
            .collect()
    }

    /// One hand-built receipt over a real id; the caller controls the
    /// established label exactly.
    fn receipt(
        key: ObjectId,
        function: &str,
        input: u8,
        role: KeyRole,
        label: Option<KeyLabel>,
    ) -> crate::semantics_edge::KeyReceipt {
        crate::semantics_edge::KeyReceipt {
            key,
            function: crate::kinds::function_id(function).unwrap(),
            input,
            role,
            position: 900 + u64::from(input),
            metadata: KeyMetadataFlags {
                requested: 0,
                established: 0,
                conflicted: 0,
            },
            label,
            key_type: None,
            attribution_valid: true,
            first_observed: false,
            lost: false,
        }
    }

    /// Start one machine, feeding its effects to the reducer; returns
    /// the operation's ordinal.
    fn start(
        &mut self,
        init_name: &str,
        session: u64,
        mechanism: Option<u64>,
        receipts: &[crate::semantics_edge::KeyReceipt],
        ts_ns: u64,
    ) -> u64 {
        let c = match mechanism {
            Some(mechanism) => init(init_name, session, mechanism, ts_ns),
            None => SemanticCall {
                function: init_name.into(),
                session,
                mechanism: 0,
                capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
                ts_ns,
                ..SemanticCall::default()
            },
        };
        let origin = EffectOrigin::from(&c);
        let before = self.sink.len();
        self.edge
            .observe_joint_with_resources(
                &c,
                &origin,
                receipts,
                &crate::keymeta::CompletionEvidence::NONE,
                false,
                &mut self.sink,
            )
            .expect("joint replay");
        assert_eq!(self.sink.len(), before + 1, "{init_name} starts");
        for effect in &self.sink[before..] {
            self.keyuse
                .observe_effect_from_stage(self.instance, effect, Some(&mut self.ledger), None, None);
        }
        started(self.sink.last().expect("start emits")).0
    }

    /// End one machine with rebuilt evidence, feeding the rebuilt
    /// terminal to the reducer; returns the rebuilt effect.
    #[allow(clippy::too_many_arguments)] // One explicit slot per evidence axis: op, return, length, corroboration.
    fn end(
        &mut self,
        op_name: &str,
        session: u64,
        rv: u64,
        capture_bits: u32,
        ts_ns: u64,
        length: Option<LengthOutcome>,
        corroboration: Option<u64>,
    ) -> OperationEffect {
        let mut c = op(op_name, session, ts_ns);
        c.rv = rv;
        c.capture = capture_bits;
        let origin = EffectOrigin::from(&c);
        let before = self.sink.len();
        self.edge.observe_with_effects(&c, &origin, &mut self.sink);
        assert_eq!(self.sink.len(), before + 1, "{op_name} ends");
        let rebuilt = match self.sink.last().expect("end emits") {
            OperationEffect::Ended {
                id,
                category,
                outcome,
                origin,
                ..
            } => OperationEffect::Ended {
                id: *id,
                category,
                outcome: *outcome,
                origin: origin.clone(),
                length,
                corroboration,
            },
            other => panic!("expected Ended, got {other:?}"),
        };
        self.keyuse
            .observe_effect_from_stage(self.instance, &rebuilt, Some(&mut self.ledger), None, None);
        rebuilt
    }

    /// Complete one direct call with rebuilt evidence; returns the
    /// rebuilt effect (`None` when the direct emits nothing).
    #[allow(clippy::too_many_arguments)] // One explicit slot per evidence axis: call, receipts, length, fresh view.
    fn direct(
        &mut self,
        call_name: &str,
        session: u64,
        mechanism: Option<u64>,
        receipts: &[crate::semantics_edge::KeyReceipt],
        ts_ns: u64,
        length: Option<LengthOutcome>,
        fresh_view: Option<u64>,
    ) -> Option<OperationEffect> {
        let mut c = call(call_name, session, CkRv::OK.0, ts_ns);
        match mechanism {
            Some(mechanism) => {
                c.mechanism = mechanism;
                c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
            }
            None => {
                c.capture = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
            }
        }
        let origin = EffectOrigin::from(&c);
        let before = self.sink.len();
        self.edge
            .observe_joint_with_resources(
                &c,
                &origin,
                receipts,
                &CompletionEvidence::NONE,
                false,
                &mut self.sink,
            )
            .expect("unresourced replay");
        if self.sink.len() == before {
            return None;
        }
        let rebuilt = match self.sink.last().expect("direct emits") {
            OperationEffect::DirectCompleted {
                id,
                category,
                mechanism,
                key_receipts,
                origin,
                internal,
                ..
            } => OperationEffect::DirectCompleted {
                id: *id,
                category,
                mechanism: *mechanism,
                key_receipts: key_receipts.clone(),
                origin: origin.clone(),
                length,
                fresh_view,
                internal: *internal,
            },
            other => panic!("expected DirectCompleted, got {other:?}"),
        };
        self.keyuse
            .observe_effect_from_stage(self.instance, &rebuilt, Some(&mut self.ledger), None, None);
        Some(rebuilt)
    }

    /// This bucket's retained inference, if the reducer attributed any.
    fn inference(
        &self,
        object: u64,
        category: &'static str,
        role: &'static str,
        metadata: &'static str,
    ) -> Option<&RowInference> {
        self.keyuse.inferred_map().get(&AggKey {
            instance: self.instance,
            object,
            category,
            role,
            metadata,
        })
    }
}

/// A sign under RSA-PKCS on an untyped key infers family `rsa` with
/// one supporting completion; the size stays unknown for lack of a
/// length trailer.
#[test]
fn keymeta_sign_under_rsa_infers_family() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    let id = ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    let end = ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
    assert_eq!(ended(&end).0, id);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.family.completions, 1);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
}

/// Two distinct specific families conflict with both sides listed;
/// a third counts in `further` without listing (first two pinned).
#[test]
fn keymeta_two_family_conflict_and_further() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    for (n, mechanism) in [0x0001u64, 0x1044, 0x1087].into_iter().enumerate() {
        let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
        let ts = 100 + n as u64 * 100;
        ctx.start("C_SignInit", 7, Some(mechanism), &[receipt], ts);
        ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), ts + 50, None, None);
    }
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.family.status, InferredStatus::Conflicting);
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.family.completions, 3);
    assert_eq!(inferred.family.conflict_value, Some(KeyFamily::Ec));
    assert_eq!(inferred.family.conflict_completions, 1);
    assert_eq!(inferred.family.further, 1);
}

/// First-seen order pins the conflict pair: reversed ingestion
/// reverses value and conflict value.
#[test]
fn keymeta_conflict_interleave_pins_first_seen() {
    for (first, second, value, conflict) in [
        (0x0001u64, 0x1044u64, KeyFamily::Rsa, KeyFamily::Ec),
        (0x1044u64, 0x0001u64, KeyFamily::Ec, KeyFamily::Rsa),
    ] {
        let ids = KeymetaCtx::object_ids(1);
        let mut ctx = KeymetaCtx::new();
        for (n, mechanism) in [first, second].into_iter().enumerate() {
            let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
            let ts = 100 + n as u64 * 100;
            ctx.start("C_SignInit", 7, Some(mechanism), &[receipt], ts);
            ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), ts + 50, None, None);
        }
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", "unknown")
            .expect("the sign row infers");
        assert_eq!(inferred.family.status, InferredStatus::Conflicting);
        assert_eq!(inferred.family.value, Some(value));
        assert_eq!(inferred.family.conflict_value, Some(conflict));
    }
}

/// The `secret` superclass accumulates beside any family and never
/// flips, in either ingestion order.
#[test]
fn keymeta_secret_never_conflicts() {
    for mechanisms in [[0x1082u64, 0x0360u64], [0x0360u64, 0x1082u64]] {
        let ids = KeymetaCtx::object_ids(1);
        let mut ctx = KeymetaCtx::new();
        for (n, mechanism) in mechanisms.into_iter().enumerate() {
            let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
            let ts = 100 + n as u64 * 100;
            ctx.start("C_SignInit", 7, Some(mechanism), &[receipt], ts);
            ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), ts + 50, None, None);
        }
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", "unknown")
            .expect("the sign row infers");
        assert_eq!(inferred.family.status, InferredStatus::Inferred);
        assert_eq!(inferred.family.value, Some(KeyFamily::Aes));
        assert_eq!(inferred.family.completions, 2);
        assert_eq!(inferred.family.conflict_value, None);
        assert_eq!(inferred.family.further, 0);
    }
}

/// A secret-first value clears a prior unknown reason, like every
/// other first-value arm (state hygiene: no stale reason behind an
/// inferred value).
#[test]
fn keymeta_secret_first_clears_unknown_reason() {
    use crate::semantics_key_use::FamilyState;
    let mut family = FamilyState::default();
    family.accumulate_family(None, 0x0500);
    assert_eq!(
        family.reason,
        Some(crate::keymeta::REASON_UNLISTED_MECHANISM)
    );
    family.accumulate_family(None, 0x0360);
    assert_eq!(family.status, InferredStatus::Inferred);
    assert_eq!(family.value, Some(KeyFamily::Secret));
    assert_eq!(family.reason, None, "secret-first clears the reason");
}
