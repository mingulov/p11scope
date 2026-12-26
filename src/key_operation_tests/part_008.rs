
/// G11/H9-§3: later-learned key metadata never rewrites S1 rows: the
/// completed row is byte-identical before and after the GET that
/// establishes values the row predates.
#[test]
fn key_operation_later_metadata_never_rewrites_rows() {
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
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let before = commit(1, &[&staging], &scene.model.project(), &keyuse);
    // The proved, label-less key rows under `unknown` metadata.
    assert_eq!(before.key_operations.len(), 1);
    assert_eq!(before.key_operations[0].metadata_at_use, "unknown");
    assert!(before.unknown_key_operations.is_empty());
    // The GET establishes Class=3 after the operation completed.
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    // The model's view learned the value (non-vacuous: the GET
    // landed), but completed history is untouched.
    let key = scene.model.project().objects[0].id;
    let flags = scene
        .model
        .key_metadata_flags(key)
        .expect("key view exists");
    assert_eq!(flags.established_count(), 1, "the GET established Class");
    assert!(flags.is_established(0), "field 0 is Class");
    let after = commit(2, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(after.key_operations, before.key_operations);
    assert_eq!(
        after.unknown_key_operations, before.unknown_key_operations,
        "completed history never rewrites"
    );
}

/// G11/H9-§3: conflicting key metadata never last-writer-wins:
/// two GETs establishing different Class values keep the earlier
/// value as history (established stays) and raise the conflict
/// bit; untouched fields and out-of-range indexes stay clear.
#[test]
fn key_operation_conflicting_metadata_keeps_earlier_value() {
    use crate::semantics_objects::METADATA_FIELDS;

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
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let before = commit(1, &[&staging], &scene.model.project(), &keyuse);
    // The proved, label-less key rows under `unknown` metadata.
    assert_eq!(before.key_operations.len(), 1);
    assert_eq!(before.key_operations[0].metadata_at_use, "unknown");
    assert!(before.unknown_key_operations.is_empty());
    // Two GETs disagree on Class: 3 first, then 4.
    for value in [3u16, 4u16] {
        let get = ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, value)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        };
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &get,
        );
    }
    let key = scene.model.project().objects[0].id;
    let flags = scene
        .model
        .key_metadata_flags(key)
        .expect("key view exists");
    assert!(flags.is_requested(0), "Class was asked");
    assert!(
        flags.is_established(0),
        "the earlier value stays as history"
    );
    assert!(
        flags.is_conflicted(0),
        "the second value conflicts, never overwrites"
    );
    for field in 1..METADATA_FIELDS {
        assert!(
            !flags.is_requested(field)
                && !flags.is_established(field)
                && !flags.is_conflicted(field),
            "field {field} untouched"
        );
    }
    assert!(
        !flags.is_conflicted(METADATA_FIELDS),
        "out of range stays clear"
    );
    let after = commit(2, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(after.key_operations, before.key_operations);
    assert_eq!(
        after.unknown_key_operations, before.unknown_key_operations,
        "completed history never rewrites"
    );
}

/// N4: the retained-row budget counts aggregate keys, not
/// operations: one two-role Wrap reserves two aggregate slots, so a
/// one-slot budget refuses it atomically (S1 preserved, PARTIAL).
#[test]
fn key_operation_wrap_reserves_two_aggregate_rows() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::with_capacity(1);
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    // Equal-handle Wrap: two usable roles, two aggregate slots.
    let wrap = ShapedS1 {
        input0: Some((CREATED_KEY, 1)),
        input1: Some((CREATED_KEY, 1)),
        ..ShapedS1::shaped("C_WrapKey", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let (_, position) = prepare_call(&mut scene, &mut staging, &wrap);
    let seal = scene.seal().expect("wrap quantum seals");
    let receipts =
        keyuse.receipts_for_call(&seal, &seal.prefix.settled()[0], &scene.model, position);
    assert_eq!(receipts.len(), 2, "both roles prove");
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    assert_eq!((joint.started(), joint.completed()), (1, 1), "S1 preserved");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(
        committed.key_operations.len() <= keyuse.capacity(),
        "a two-role Wrap consumes two aggregate slots: {:?}",
        committed.key_operations
    );
    assert!(
        committed.key_operations.is_empty(),
        "atomic refusal rows nothing"
    );
    assert_eq!(committed.budgets.key_refused, 1);
    assert!(keyuse.evidence().partial, "refusal makes coverage PARTIAL");
}

/// N4: repeated uses of one aggregate update its counters without
/// consuming new slots: two identical proved Signs share one bucket.
#[test]
fn key_operation_repeated_use_updates_one_aggregate() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::with_capacity(1);
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    for _ in 0..2 {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        );
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        );
    }
    assert_eq!((joint.started(), joint.completed()), (2, 2));
    assert!(!keyuse.evidence().partial, "one bucket suffices");
    assert_eq!(keyuse.evidence().rows_refused, 0);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.key_operations.len(), 1);
    let row = &committed.key_operations[0];
    assert_eq!(
        (row.category, row.role, row.metadata_at_use),
        ("sign", "key", "rsa_2048")
    );
    assert_eq!((row.started, row.completed), (2, 2));
    assert_eq!(committed.budgets.key_occupied, 1);
}

/// N5: refused associations preserve their terminal outcomes in
/// fixed unknown summaries (Completed/Failed/Cancelled/Unknown per
/// category/reason) without allocating a positive row: one proved
/// bucket, one admitted and four refused instances, one terminal
/// per outcome.
#[test]
fn key_operation_refused_terminals_preserve_outcomes() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::semantics_edge::OperationOutcome;

    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut probe = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let start = sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Started { .. }))
        .cloned()
        .expect("proved start");
    let mut end_sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut KeyUseReducer::new(),
        &mut end_sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let completed = end_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .cloned()
        .expect("completed terminal");
    // One bucket: instance 0 admits, instances 1..=4 refuse.
    let mut keyuse = KeyUseReducer::with_capacity(1);
    for n in 0..=4u32 {
        keyuse.observe_effect_from_stage(
            RegistryInstanceId::from_raw(n),
            &start,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    }
    assert_eq!(keyuse.aggregates().len(), 1);
    assert_eq!(keyuse.refused_opens().len(), 4);
    // The admitted terminal closes its bucket; each refused
    // terminal preserves its outcome in the fixed summary.
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(0),
        &completed,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(1),
        &completed,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    // Failed: a bad-rv terminal on the same ordinal.
    let mut edge = EdgeSemantics::default();
    let mut failed_sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    feed(&mut edge, &mut failed_sink, &c);
    let c = call("C_Sign", 7, 0x30, 200);
    let failed = feed(&mut edge, &mut failed_sink, &c);
    assert!(matches!(
        failed[0],
        OperationEffect::Ended {
            outcome: OperationOutcome::Failed,
            ..
        }
    ));
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(2),
        &failed[0],
        Some(&mut assoc_ledger),
        None,
        None,
    );
    // Cancelled: a competing Init ends the old machine.
    let mut edge = EdgeSemantics::default();
    let mut cancelled_sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    feed(&mut edge, &mut cancelled_sink, &c);
    let c = init("C_SignInit", 7, RSA_PKCS, 200);
    let cancelled = feed(&mut edge, &mut cancelled_sink, &c);
    let cancelled_end = cancelled
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .expect("replacement terminal");
    assert!(matches!(
        cancelled_end,
        OperationEffect::Ended {
            outcome: OperationOutcome::Cancelled,
            ..
        }
    ));
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(3),
        cancelled_end,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    // Unknown: loss disposal ends the live machine.
    let mut edge = EdgeSemantics::default();
    let mut unknown_sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    feed(&mut edge, &mut unknown_sink, &c);
    let mut lost_sink = Vec::new();
    edge.invalidate_with_effects(&mut lost_sink);
    let unknown = lost_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .expect("loss terminal");
    assert!(matches!(
        unknown,
        OperationEffect::Ended {
            outcome: OperationOutcome::Unknown,
            ..
        }
    ));
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(4),
        unknown,
        Some(&mut assoc_ledger),
        None,
        None,
    );

    assert!(keyuse.refused_opens().is_empty());
    assert_eq!(keyuse.aggregates().len(), 1, "no positive row for refusals");
    assert_eq!(keyuse.evidence().refused_terminals, 4);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let summary = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("refused terminals summarize per outcome");
    assert_eq!(
        (
            summary.completed,
            summary.failed,
            summary.cancelled,
            summary.unknown
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(summary.active, 0);
    let admitted = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("admitted bucket stands");
    assert_eq!((admitted.started, admitted.completed), (1, 1));
}

/// G11/H9-§3/§91: key-operation rows are bounded (65,536):
/// history is never evicted for a new row. At N+1 the new
/// association is refused — S1 preserved, old rows intact — with
/// explicit PARTIAL evidence, and terminals of refused
/// associations land in fixed counters without allocating rows.
#[test]
fn key_operation_row_retention_bounds() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::key_operation_projection::KEY_OP_ROW_CAPACITY;

    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let instance = RegistryInstanceId::from_raw(3);
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    assert_eq!(KEY_OP_ROW_CAPACITY, 65_536);
    // Receipt-less operations never consume aggregate slots: they
    // count in fixed unknown summaries, however many arrive.
    for n in 0..65_546u64 {
        let mut sink = Vec::new();
        let c = op("C_GenerateKey", 7, 1_000 + n);
        let origin = EffectOrigin::from(&c);
        edge.observe_with_effects(&c, &origin, &mut sink);
        assert_eq!(sink.len(), 1);
        keyuse.observe_effect_from_stage(instance, &sink[0], Some(&mut assoc_ledger), None, None);
    }
    assert!(keyuse.aggregates().is_empty(), "no bucket without a key");
    assert!(!keyuse.evidence().partial, "fixed summaries never refuse");
    assert_eq!(keyuse.evidence().rows_refused, 0);
    let marker = JointStaging::select_s1_only();
    let model = ObjectSemantics::new().project();
    let committed = commit(1, &[&marker], &model, &keyuse);
    let row = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "generate_key" && row.reason == "not_applicable")
        .expect("receipt-less directs summarize");
    assert_eq!(row.completed, 65_546);

    // One real proved start, fanned out over distinct instances:
    // each instance is its own aggregate bucket.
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
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let start = sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Started { .. }))
        .cloned()
        .expect("proved start");
    // The sign terminal, fanned out with the start below.
    let mut end_sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut KeyUseReducer::new(),
        &mut end_sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let end = end_sink
        .iter()
        .rev()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .cloned()
        .expect("sign terminal");
    // Fill exactly to capacity across instances, in waves of 1,024
    // live opens (N1c): the unified census caps simultaneous opens
    // while the 65,536 aggregate buckets retain closed history.
    let mut keyuse = KeyUseReducer::new();
    for wave in 0..64u32 {
        for n in 0..1_024u32 {
            let instance = RegistryInstanceId::from_raw(wave * 1_024 + n);
            keyuse.observe_effect_from_stage(instance, &start, Some(&mut assoc_ledger), None, None);
        }
        for n in 0..1_024u32 {
            let instance = RegistryInstanceId::from_raw(wave * 1_024 + n);
            keyuse.observe_effect_from_stage(instance, &end, Some(&mut assoc_ledger), None, None);
        }
    }
    assert_eq!(keyuse.aggregates().len(), KEY_OP_ROW_CAPACITY);
    assert!(keyuse.open().is_empty(), "waves close their opens");
    assert!(!keyuse.evidence().partial, "exact fit is not partial");
    // N+1 refuses: S1 still completes, old buckets intact, PARTIAL.
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(65_536),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    assert_eq!(keyuse.aggregates().len(), KEY_OP_ROW_CAPACITY);
    let evidence = keyuse.evidence();
    assert!(evidence.partial, "refusal makes coverage PARTIAL");
    assert_eq!(evidence.rows_refused, 1);
    assert_eq!(keyuse.refused_opens().len(), 1);
    let first = keyuse
        .aggregates()
        .values()
        .next()
        .expect("history never evicted");
    assert_eq!((first.started, first.active), (1, 0));
    // The refused start's terminal lands counted without a bucket.
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(65_536),
        &end,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    assert_eq!(keyuse.aggregates().len(), KEY_OP_ROW_CAPACITY);
    assert_eq!(keyuse.evidence().refused_terminals, 1);
    assert!(keyuse.refused_opens().is_empty());
    let closed = keyuse.aggregates().values().next().expect("first bucket");
    assert_eq!((closed.completed, closed.active), (1, 0));

    // Small-N twin: reservation at start, reserved closes reuse
    // their bucket allocation-free, N+1 refuses starts and directs.
    let mut keyuse = KeyUseReducer::with_capacity(2);
    assert_eq!(keyuse.capacity(), 2, "injected bound");
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(0),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(1),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    assert_eq!(keyuse.open().len(), 2, "both starts reserved");
    assert!(!keyuse.evidence().partial);
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(0),
        &end,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    assert_eq!(keyuse.aggregates().len(), 2, "the end reused its bucket");
    assert!(!keyuse.evidence().partial, "reserved closes never refuse");
    // N+1: a proved start refuses, while receipt-less operations
    // still count in fixed summaries at full budget.
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(2),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    assert_eq!(keyuse.evidence().rows_refused, 1);
    assert!(keyuse.evidence().partial);
    assert_eq!(keyuse.refused_opens().len(), 1);
    let mut sink = Vec::new();
    let c = op("C_GenerateKey", 7, 500_000);
    let origin = EffectOrigin::from(&c);
    edge.observe_with_effects(&c, &origin, &mut sink);
    keyuse.observe_effect_from_stage(instance, &sink[0], Some(&mut assoc_ledger), None, None);
    assert_eq!(
        keyuse.evidence().rows_refused,
        1,
        "fixed summaries never refuse"
    );
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(2),
        &end,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    assert_eq!(
        keyuse.aggregates().len(),
        2,
        "refused terminals row nothing"
    );
    assert_eq!(keyuse.evidence().refused_terminals, 1);
    assert!(keyuse.refused_opens().is_empty());
}

/// C1: the key-use join namespaces reducer-local operation IDs by
/// exact instance: concurrent equal-ordinal starts on two instances
/// stay partitioned, reversed terminals close their own custody
/// (never a sibling's), refused starts are namespaced too, and an
/// exact duplicate start refuses loudly instead of overwriting
/// unrelated custody.
#[test]
fn key_operation_cross_instance_operation_identity() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    let a = RegistryInstanceId::from_raw(10);
    let b = RegistryInstanceId::from_raw(11);
    let mut ea = EdgeSemantics::default();
    let mut eb = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    // Concurrent equal-ordinal starts: Sign on i10, Verify on i11.
    let mut sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    let origin = EffectOrigin::from(&c);
    ea.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &crate::keymeta::CompletionEvidence::NONE,
        false,
        &mut sink,
    )
    .expect("joint replay");
    let start_a = sink.last().cloned().unwrap();
    let c = init("C_VerifyInit", 7, AES_GCM, 100);
    let origin = EffectOrigin::from(&c);
    eb.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &crate::keymeta::CompletionEvidence::NONE,
        false,
        &mut sink,
    )
    .expect("joint replay");
    let start_b = sink.last().cloned().unwrap();
    assert_eq!(
        started(&start_a).0,
        started(&start_b).0,
        "equal ordinals collide"
    );
    keyuse.observe_effect_from_stage(a, &start_a, Some(&mut assoc_ledger), None, None);
    keyuse.observe_effect_from_stage(b, &start_b, Some(&mut assoc_ledger), None, None);
    assert_eq!((ea.started(), eb.started()), (1, 1));
    assert_eq!(keyuse.open().len(), 2, "both custodies retained");
    // Reversed terminals: i11's Verify first, then i10's Sign.
    let c = op("C_Verify", 7, 200);
    let origin = EffectOrigin::from(&c);
    eb.observe_with_effects(&c, &origin, &mut sink);
    keyuse.observe_effect_from_stage(b, sink.last().unwrap(), Some(&mut assoc_ledger), None, None);
    let c = op("C_Sign", 7, 300);
    let origin = EffectOrigin::from(&c);
    ea.observe_with_effects(&c, &origin, &mut sink);
    keyuse.observe_effect_from_stage(a, sink.last().unwrap(), Some(&mut assoc_ledger), None, None);
    assert!(keyuse.open().is_empty());
    // Each terminal closed its own custody: both categories counted,
    // nothing orphaned (a cross-close would orphan one terminal).
    assert_eq!(keyuse.evidence().orphan_ends, 0);
    let marker = JointStaging::select_s1_only();
    let model = ObjectSemantics::new().project();
    let committed = commit(1, &[&marker], &model, &keyuse);
    for category in ["sign", "verify"] {
        let row = committed
            .unknown_key_operations
            .iter()
            .find(|row| row.category == category && row.reason == "unbound")
            .expect("terminal counted");
        assert_eq!((row.completed, row.active), (1, 0));
    }
    assert!(
        committed
            .unknown_key_operations
            .iter()
            .all(|row| row.category != "unknown"),
        "no orphaned terminal"
    );

    // Refused starts are namespaced: with one proved bucket, i10's
    // start admits, i11's equal-ordinal start refuses without
    // touching i10's open, and each terminal lands in its place.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut probe = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let start = sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Started { .. }))
        .cloned()
        .expect("proved start");
    let mut terminator = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut KeyUseReducer::new(),
        &mut terminator,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let end = terminator
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .cloned()
        .expect("sign terminal");
    let mut keyuse = KeyUseReducer::with_capacity(1);
    keyuse.observe_effect_from_stage(a, &start, Some(&mut assoc_ledger), None, None);
    keyuse.observe_effect_from_stage(b, &start, Some(&mut assoc_ledger), None, None);
    assert_eq!(keyuse.open().len(), 1);
    assert_eq!(keyuse.refused_opens().len(), 1);
    keyuse.observe_effect_from_stage(a, &end, Some(&mut assoc_ledger), None, None);
    let buckets: Vec<_> = keyuse.aggregates().iter().collect();
    assert_eq!(buckets.len(), 1);
    assert_eq!((buckets[0].0.instance, buckets[0].0.category), (a, "sign"));
    assert_eq!((buckets[0].1.started, buckets[0].1.completed), (1, 1));
    keyuse.observe_effect_from_stage(b, &end, Some(&mut assoc_ledger), None, None);
    assert_eq!(
        keyuse.aggregates().len(),
        1,
        "refused terminals row nothing"
    );
    assert_eq!(keyuse.evidence().refused_terminals, 1);

    // An exact duplicate start refuses loudly; the original custody
    // stands, never overwritten.
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    let origin = EffectOrigin::from(&c);
    edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut sink,
        )
        .expect("joint replay");
    let start = sink.last().cloned().unwrap();
    keyuse.observe_effect_from_stage(a, &start, Some(&mut assoc_ledger), None, None);
    keyuse.observe_effect_from_stage(a, &start, Some(&mut assoc_ledger), None, None);
    assert_eq!(keyuse.open().len(), 1);
    assert_eq!(keyuse.evidence().duplicate_starts, 1);
    assert!(keyuse.aggregates().is_empty());
}

// ==================== Checkbox 4: one projection, three consumers ====================

use crate::discovery::caller_registry::RegistryLimits;
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::inventory::render_json_from_presentation;
use crate::inventory_dashboard::{DashboardState, DisplayFrame, LogTail, Viewport, render_frame};
use crate::inventory_events::{EventWriter, KeyOperationEmitter};
use crate::inventory_present::Presentation;
use crate::key_operation_projection::{
    ObjectObservations, ObsStatus, ObservationPublisher, object_observations_json, producer::commit,
};
use std::collections::BTreeMap;

/// A private scratch dir for stream files (0700, TMPDIR-backed).
fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    dir
}

/// Read every stream file (rotations oldest-first, live last) into
/// parsed lines.
fn read_stream(dir: &std::path::Path, live: &str) -> Vec<serde_json::Value> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name == live || name.starts_with(&format!("{live}.")))
        .collect();
    let sequence = |name: &String| -> (bool, u64) {
        if name == live {
            return (true, u64::MAX);
        }
        let suffix = name.strip_prefix(&format!("{live}.")).unwrap_or("");
        (false, suffix.parse().unwrap_or(u64::MAX))
    };
    files.sort_by_key(sequence);
    let mut lines = Vec::new();
    for name in files {
        let body = std::fs::read_to_string(dir.join(&name)).unwrap();
        for line in body.lines() {
            lines.push(
                serde_json::from_str(line)
                    .unwrap_or_else(|_| panic!("{name}: unparsable line: {line:?}")),
            );
        }
    }
    lines
}
