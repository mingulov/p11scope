
/// Item 7 (adapter link): adapter-generated KEM verdicts reach the
/// original wire and commit. The production entry/return adapters
/// run under scripted registers; their exact input/result verdicts
/// shape the admitted BEGIN/END; seal, reducer and commit publish
/// those identities. Query/P0/non-OK legs prove no invented
/// authority and unchanged S1 against literal controls.
#[test]
fn key_operation_kem_adapter_reads_reach_original_wire_and_commit() {
    use p11scope_ebpf_common::FnReader;
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_flow::{adapter_fill_return, adapter_kem_entry};
    use p11scope_ebpf_common::object_wire::{
        ObjectDescriptorWire, ObjectStart, canonical_object_wire,
    };
    struct Spy {
        table: [(u8, Option<u64>); 7],
        cell: Result<u64, ()>,
        fetches: Vec<u8>,
        reads: Vec<u64>,
    }
    impl Spy {
        // One explicit parameter per adapter input: side, descriptor,
        // row, layout, sp, gate, output flag.
        #[allow(clippy::too_many_arguments)]
        fn entry(
            &mut self,
            side: Option<&mut ObjectStart>,
            descriptor: u32,
            row: Option<&ObjectDescriptorWire>,
            layout: LinuxLayout,
            sp: u64,
            kem_wired: bool,
            output_non_null: bool,
        ) -> bool {
            adapter_kem_entry(
                side,
                descriptor,
                row,
                layout,
                sp,
                kem_wired,
                output_non_null,
                false,
                &mut |index| {
                    self.fetches.push(index);
                    if index == 7 {
                        return None;
                    }
                    self.table
                        .iter()
                        .find_map(|slot| (slot.0 == index).then_some(slot.1).flatten())
                },
                FnReader(|address, _layout| {
                    self.reads.push(address);
                    self.cell
                }),
            )
        }
    }
    fn native_entry_side(descriptor: u32, action: u8) -> ObjectStart {
        ObjectStart {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 0xC0FF_EE00_C0FF_EE00,
                exec_id: 0xE9EC_1D00_E9EC_1D00,
            },
            entry_ns: 0x1111_2222_3333_4444,
            descriptor_index: descriptor,
            action,
            phase: 1,
            ..ObjectStart::default()
        }
    }
    // Run both production adapters; return the shaped verdicts
    // ((input word, status) x2, (result word, status)) plus the
    // acquisition logs and both adapter verdicts.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn adapters(
        function: u32,
        layout: LinuxLayout,
        args: [(u8, Option<u64>); 7],
        cell: Result<u64, ()>,
        kem_wired: bool,
        output_non_null: bool,
        rv: u64,
        joined: bool,
        result_word: u64,
    ) -> (
        (u64, u8),
        (u64, u8),
        (u64, u8),
        Vec<u8>,
        Vec<u64>,
        bool,
        bool,
    ) {
        let row = canonical_object_wire(function);
        let descriptor = function + 1;
        let mut spy = Spy {
            table: args,
            cell,
            fetches: Vec::new(),
            reads: Vec::new(),
        };
        let mut side = native_entry_side(descriptor, row.action);
        let entry_ok = spy.entry(
            Some(&mut side),
            descriptor,
            Some(&row),
            layout,
            0x1000,
            kem_wired,
            output_non_null,
        );
        let inputs = (side.inputs, side.input_statuses, side.phase);
        let mut ret_reads = Vec::new();
        let return_ok = adapter_fill_return(
            Some(&mut side),
            descriptor,
            Some(&row),
            rv,
            layout,
            0,
            0,
            joined,
            FnReader(|address, _layout| {
                ret_reads.push(address);
                Ok(result_word)
            }),
        );
        (
            (inputs.0[0], inputs.1[0]),
            (inputs.0[1], inputs.1[1]),
            (side.result_ptrs[0], side.result_statuses[0]),
            spy.fetches,
            [spy.reads, ret_reads].concat(),
            entry_ok,
            return_ok,
        )
    }
    fn drive_shaped(
        call: &ShapedS1,
        create_result: Option<u64>,
    ) -> (
        JointScene,
        JointStaging,
        EdgeSemantics,
        KeyUseReducer,
        SealSuccess,
    ) {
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
                result: create_result,
                ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
            },
        );
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            call,
        );
        (scene, staging, joint, keyuse, success)
    }
    // Healthy FULL legs, both functions and ABIs: the adapter
    // words reach the commit as the referenced input and the
    // minted output; the KEM creation publishes.
    // S1 shape control: the create quantum alone is count-only,
    // so each leg's (1, 1) is exactly the KEM direct completion.
    {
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
        assert_eq!(
            (joint.started(), joint.completed(), joint.failed()),
            (0, 0, 0),
            "create alone counts nothing"
        );
    }
    for (leg, (encapsulate, layout)) in [
        (true, LinuxLayout::Lp64),
        (true, LinuxLayout::Ilp32),
        (false, LinuxLayout::Lp64),
        (false, LinuxLayout::Ilp32),
    ]
    .into_iter()
    .enumerate()
    {
        let function = if encapsulate { 92 } else { 93 };
        let name = if encapsulate {
            "C_EncapsulateKey"
        } else {
            "C_DecapsulateKey"
        };
        let capture = if encapsulate {
            kem_encap_capture()
        } else {
            kem_decap_capture()
        };
        // Words must fit the leg's ABI: 64-bit constants are
        // unrepresentable in Ilp32 registers (status 4), so Ilp32
        // legs create and join a 32-bit input and mint 32-bit
        // outputs. The join is by word in every leg.
        let input_word = if matches!(layout, LinuxLayout::Ilp32) {
            0x7172
        } else {
            CREATED_KEY
        };
        let create_result = Some(input_word);
        let output = if matches!(layout, LinuxLayout::Ilp32) {
            0x7740 + leg as u64
        } else {
            0x7710_0000_0000_0000u64 | (leg as u64 + 1)
        };
        let (input0, input1, result, fetches, reads, entry_ok, return_ok) = adapters(
            function,
            layout,
            [
                (2, Some(input_word)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, if encapsulate { Some(0x6000) } else { Some(9) }),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
            true,
            true,
            0,
            true,
            output,
        );
        assert!(entry_ok && return_ok, "leg {leg}");
        assert_eq!(input0, (input_word, 1), "leg {leg}");
        assert_eq!(input1, (0, 0), "leg {leg}");
        assert_eq!(result, (output, 1), "leg {leg}");
        assert_eq!(
            fetches,
            if encapsulate {
                vec![2, 3, 4, 6, 5]
            } else {
                vec![2, 3, 4, 5]
            },
            "leg {leg}"
        );
        assert_eq!(reads.len(), 2, "leg {leg}: entry cell plus return read");
        let call = ShapedS1 {
            input0: Some(input0),
            input1: Some(input1),
            kem_result: Some(result),
            ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture)
        };
        let (scene, staging, joint, keyuse, success) = drive_shaped(&call, create_result);
        let created: Vec<_> = success
            .effects
            .effects
            .iter()
            .filter_map(|effect| match effect {
                crate::semantics_objects::ObjectEffect::Created { slot, object, .. } => {
                    Some((*slot, *object))
                }
                _ => None,
            })
            .collect();
        assert_eq!(created.len(), 1, "leg {leg}: one output minted");
        assert_eq!(created[0].0, 0, "leg {leg}: slot 0 only");
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        let creation = if encapsulate {
            "encapsulate"
        } else {
            "decapsulate"
        };
        let created_row = committed
            .objects
            .iter()
            .find(|row| row.creation == Some(creation))
            .unwrap_or_else(|| panic!("leg {leg}: minted output publishes"));
        assert_eq!(created_row.creation, Some(creation), "leg {leg}");
        assert_eq!((joint.started(), joint.completed()), (1, 1), "leg {leg}");
        // The literal control commits identically: the adapter
        // verdicts encode exactly as hand-shaped bytes.
        let (scene, staging, joint, keyuse, _) = drive_shaped(
            &ShapedS1 {
                input0: Some((input_word, 1)),
                input1: Some((0, 0)),
                kem_result: Some((output, 1)),
                ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture)
            },
            create_result,
        );
        let control = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            crate::key_operation_projection::object_observations_json(&committed),
            crate::key_operation_projection::object_observations_json(&control),
            "leg {leg}"
        );
        assert_eq!((joint.started(), joint.completed()), (1, 1), "leg {leg}");
    }
    // Encapsulation query shapes retain no result: no creation,
    // unknown input, no S1 operation, and the END slot is irrelevant
    // (the adapter (0, UNREADABLE) commits exactly as the default
    // END).
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let input_word = if matches!(layout, LinuxLayout::Ilp32) {
            0x7172
        } else {
            CREATED_KEY
        };
        let create_result = Some(input_word);
        let (input0, input1, result, _, reads, entry_ok, return_ok) = adapters(
            92,
            layout,
            [
                (2, Some(input_word)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
            true,
            false,
            0,
            true,
            0,
        );
        assert!(entry_ok && return_ok);
        assert_eq!(input0, (input_word, 1));
        assert_eq!(result, (0, 2));
        assert!(reads.is_empty(), "query reads nothing");
        let call = ShapedS1 {
            input0: Some(input0),
            input1: Some(input1),
            kem_result: Some(result),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_query_capture())
        };
        let (scene, staging, joint, keyuse, success) = drive_shaped(&call, create_result);
        assert!(
            !success.effects.effects.iter().any(|effect| matches!(
                effect,
                crate::semantics_objects::ObjectEffect::Created { .. }
            )),
            "query mints nothing"
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(committed.key_operations.is_empty(), "query proves nothing");
        assert_eq!(
            (joint.started(), joint.completed()),
            (0, 0),
            "a query counts no S1 operation"
        );
        let (scene, staging, joint, keyuse, _) = drive_shaped(
            &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_query_capture()),
            None,
        );
        let control = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            crate::key_operation_projection::object_observations_json(&committed),
            crate::key_operation_projection::object_observations_json(&control),
        );
        assert_eq!(
            (joint.started(), joint.completed()),
            (0, 0),
            "a query counts no S1 operation"
        );
    }
    // P0 legs carry the refusal verdicts: unreadable input, no
    // creation, zero adapter reads, S1 preserved.
    for (function, name, capture) in [
        (92, "C_EncapsulateKey", kem_encap_capture()),
        (93, "C_DecapsulateKey", kem_decap_capture()),
    ] {
        let (input0, _, result, fetches, reads, entry_ok, return_ok) = adapters(
            function,
            LinuxLayout::Lp64,
            [
                (2, Some(CREATED_KEY)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
            false,
            true,
            0,
            true,
            0,
        );
        assert!(entry_ok && return_ok);
        assert_eq!(input0, (0, 7));
        assert_eq!(result, (0, 2));
        assert!(fetches.is_empty() && reads.is_empty());
        let (scene, staging, joint, keyuse, success) = drive_shaped(
            &ShapedS1 {
                input0: Some(input0),
                input1: Some((0, 0)),
                kem_result: Some(result),
                ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture)
            },
            None,
        );
        assert!(
            !success.effects.effects.iter().any(|effect| matches!(
                effect,
                crate::semantics_objects::ObjectEffect::Created { .. }
            )),
            "{name}: P0 mints nothing"
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(
            committed.key_operations.is_empty(),
            "{name}: P0 proves nothing"
        );
        assert_eq!((joint.started(), joint.completed()), (1, 1));
    }
    // A failing return withholds the word: no creation, no read,
    // the failed completion accounts in S1.
    let (_, _, result, _, reads, entry_ok, return_ok) = adapters(
        92,
        LinuxLayout::Lp64,
        [
            (2, Some(CREATED_KEY)),
            (3, Some(0x5000)),
            (4, Some(2)),
            (5, Some(0x8000)),
            (6, Some(0x6000)),
            (7, None),
            (0, None),
        ],
        Ok(0x7000),
        true,
        true,
        CkRv::BUFFER_TOO_SMALL.0,
        true,
        0,
    );
    assert!(entry_ok && return_ok);
    assert_eq!(result, (0, 7));
    assert_eq!(
        reads.len(),
        1,
        "entry cell only; failed return reads nothing"
    );
    let (scene, staging, joint, keyuse, success) = drive_shaped(
        &ShapedS1 {
            input0: Some((CREATED_KEY, 1)),
            input1: Some((0, 0)),
            kem_result: Some(result),
            ..ShapedS1::shaped(
                "C_EncapsulateKey",
                CkRv::BUFFER_TOO_SMALL.0,
                0x17,
                kem_encap_capture(),
            )
        },
        None,
    );
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Created { .. }
        )),
        "failed return mints nothing"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(committed.key_operations.is_empty());
    assert_eq!((joint.started(), joint.completed()), (0, 0));
    // Failed directs emit and count nothing: `failed` counts
    // machine ends only. S1 is exactly the create-only baseline.
    assert_eq!(joint.failed(), 0);
    // Identity flow: two adapter-shaped mints with distinct words
    // publish two live objects; both uses join the same input.
    // Ignored words would rebind one handle instead.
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
    let mut created_ids = Vec::new();
    let mut referenced = Vec::new();
    for word in [0x7721u64, 0x7722u64] {
        let (_, _, result, _, _, entry_ok, return_ok) = adapters(
            92,
            LinuxLayout::Lp64,
            [
                (2, Some(CREATED_KEY)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, Some(0x6000)),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
            true,
            true,
            0,
            true,
            word,
        );
        assert!(entry_ok && return_ok);
        assert_eq!(result, (word, 1));
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1 {
                input0: Some((CREATED_KEY, 1)),
                input1: Some((0, 0)),
                kem_result: Some(result),
                ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
            },
        );
        for effect in &success.effects.effects {
            match effect {
                crate::semantics_objects::ObjectEffect::Created { object, .. } => {
                    created_ids.push(*object);
                }
                crate::semantics_objects::ObjectEffect::Referenced { object, input, .. } => {
                    referenced.push((*object, *input));
                }
                _ => {}
            }
        }
    }
    assert_eq!(created_ids.len(), 2, "two distinct outputs minted");
    assert!(
        created_ids[0] != created_ids[1],
        "distinct words, distinct views"
    );
    assert_eq!(referenced.len(), 2, "both uses join");
    assert!(referenced[0] == referenced[1], "same live input");
    assert_eq!(referenced[0].1, Some(0), "input ordinal 0");
    assert!(
        !created_ids.contains(&referenced[0].0),
        "input is not an output"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        committed
            .objects
            .iter()
            .filter(|row| row.creation == Some("encapsulate"))
            .count(),
        2,
        "both outputs publish"
    );
    // Unknown/count-only provider control: the same KEM call under an
    // S1Only feed reduces S1-direct with no object authority — no
    // objects, no key operations, exactly one unknown-key row.
    let mut s1only = EdgeSemantics::default();
    let mut s1only_sink = Vec::new();
    let mut s1only_keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    feed(
        &mut s1only,
        &mut s1only_sink,
        &call("C_OpenSession", 9, CkRv::OK.0, 90),
    );
    feed(
        &mut s1only,
        &mut s1only_sink,
        &call("C_EncapsulateKey", 9, CkRv::OK.0, 100),
    );
    for effect in &s1only_sink {
        s1only_keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    let empty = JointScene::new();
    let s1only_staging = JointStaging::select_s1_only();
    let twin = crate::key_operation_projection::producer::commit_with_journal_linked(
        1,
        &[&s1only_staging],
        &empty.model.project(),
        &s1only_keyuse,
        &crate::discovery::caller_registry::instance_input::FoldedJointEvidence::default(),
        true,
    );
    assert!(twin.objects.is_empty() && twin.key_operations.is_empty());
    assert_eq!(twin.unknown_key_operations.len(), 1);
    let row = &twin.unknown_key_operations[0];
    assert_eq!(row.category, "encapsulate");
    assert_eq!(
        row.reason, "role_unavailable",
        "no object proof, no KEM role"
    );
    assert_eq!((row.completed, row.active), (1, 0));
}
