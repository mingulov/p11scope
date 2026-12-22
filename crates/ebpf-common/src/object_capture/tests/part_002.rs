
// Mutation caught: any wrong input position, zero/import rule, RV gate,
// pair-overlap/duplicate/partial rule, span check or template authorization.
#[test]
fn object_producer_object_family_matrix() {
    assert_eq!(INPUT_MATRIX.len(), 27);
    assert_eq!(pkcs11_module::FUNCTION_NAMES.len(), 104);
    for (name, present) in INPUT_MATRIX {
        let descriptor = object_policy::object_descriptor(fid(name)).unwrap();
        assert_eq!(
            [
                descriptor.input_args[0] != ARG_NONE,
                descriptor.input_args[1] != ARG_NONE
            ],
            *present,
            "{name}: input presence drifted from policy"
        );
    }

    // (a) Scalar entry inputs across every approved family.
    for (name, present) in INPUT_MATRIX {
        let function = fid(name);
        let (verdict, words) =
            capture_entry_inputs(function, [Some(0x1111), Some(0x2222)], LinuxLayout::Lp64);
        assert!(verdict.supported, "{name}");
        assert_eq!(verdict.object_flags, 0, "{name}");
        for i in 0..2 {
            let expected = if present[i] {
                (hst::VALUE, if i == 0 { 0x1111 } else { 0x2222 })
            } else {
                (hst::ABSENT, 0)
            };
            assert_eq!(verdict.statuses[i], expected.0, "{name}[{i}] status");
            assert_eq!(words[i], expected.1, "{name}[{i}] word");
        }
        // Full-width LP64 handles pass through.
        let (verdict, words) = capture_entry_inputs(
            function,
            [Some(u64::MAX), Some(0x1_0000_0001)],
            LinuxLayout::Lp64,
        );
        for i in 0..2 {
            assert_eq!(
                verdict.statuses[i],
                if present[i] { hst::VALUE } else { hst::ABSENT },
                "{name}[{i}] wide"
            );
            assert_eq!(
                words[i],
                if present[i] {
                    if i == 0 {
                        u64::MAX
                    } else {
                        0x1_0000_0001
                    }
                } else {
                    0
                },
                "{name}[{i}] wide word"
            );
        }
        // Zero is invalid except optional absent import keys.
        let (verdict, words) =
            capture_entry_inputs(function, [Some(0), Some(0)], LinuxLayout::Lp64);
        assert!(verdict.supported, "{name}");
        assert_eq!(verdict.object_flags, 0, "{name}");
        for i in 0..2 {
            let expected = if !present[i] || *name == "C_SetOperationState" {
                hst::ABSENT
            } else {
                hst::INVALID_ZERO
            };
            assert_eq!(verdict.statuses[i], expected, "{name} zero[{i}]");
            assert_eq!(words[i], 0, "{name} zero[{i}] word");
        }
        // Unreadable arguments cannot join and raise the failure flag.
        let (verdict, words) = capture_entry_inputs(function, [None, None], LinuxLayout::Lp64);
        let any_present = present[0] || present[1];
        assert_eq!(
            verdict.object_flags,
            if any_present {
                ofl::ARG_READ_FAILURE
            } else {
                0
            },
            "{name} unreadable flags"
        );
        for i in 0..2 {
            assert_eq!(
                verdict.statuses[i],
                if present[i] {
                    hst::UNREADABLE
                } else {
                    hst::ABSENT
                },
                "{name} unreadable[{i}]"
            );
            assert_eq!(words[i], 0, "{name} unreadable[{i}] word");
        }
        // ia32 rejects words with high bits; u32::MAX stays valid.
        let (verdict, words) = capture_entry_inputs(
            function,
            [Some(0x1_0000_0001), Some(u32::MAX as u64)],
            LinuxLayout::Ilp32,
        );
        assert_eq!(
            verdict.statuses[0],
            if present[0] {
                hst::INVALID_SPAN
            } else {
                hst::ABSENT
            },
            "{name} ia32 high[{i}]",
            i = 0
        );
        assert_eq!(words[0], 0, "{name} ia32 high word");
        assert_eq!(
            verdict.statuses[1],
            if present[1] { hst::VALUE } else { hst::ABSENT },
            "{name} ia32 max[{i}]",
            i = 1
        );
    }
    // Import keys are independently optional.
    let import = fid("C_SetOperationState");
    for (args, statuses, words) in [
        ([Some(0x51), Some(0)], [hst::VALUE, hst::ABSENT], [0x51, 0]),
        ([Some(0), Some(0x52)], [hst::ABSENT, hst::VALUE], [0, 0x52]),
        ([None, Some(0x53)], [hst::UNREADABLE, hst::VALUE], [0, 0x53]),
    ] {
        let (verdict, got_words) = capture_entry_inputs(import, args, LinuxLayout::Lp64);
        assert!(verdict.supported);
        assert_eq!(verdict.statuses, statuses);
        assert_eq!(got_words, words);
    }
    let (verdict, _) = capture_entry_inputs(import, [None, Some(0)], LinuxLayout::Lp64);
    assert_eq!(verdict.object_flags, ofl::ARG_READ_FAILURE);

    // (b) Unsupported neighbors and unknown ordinals observe nothing.
    for name in UNSUPPORTED_NAMES {
        let (verdict, words) =
            capture_entry_inputs(fid(name), [Some(0x1111), Some(0x2222)], LinuxLayout::Lp64);
        assert!(!verdict.supported, "{name}");
        assert_eq!(verdict.statuses, [hst::ABSENT, hst::ABSENT], "{name}");
        assert_eq!(verdict.object_flags, 0, "{name}");
        assert_eq!(words, [0, 0], "{name}");
    }
    for ordinal in [104u32, 105, 0x8000_0000, u32::MAX] {
        let (verdict, words) =
            capture_entry_inputs(ordinal, [Some(0x1111), Some(0x2222)], LinuxLayout::Lp64);
        assert!(!verdict.supported, "ordinal {ordinal}");
        assert_eq!(verdict.statuses, [hst::ABSENT, hst::ABSENT]);
        assert_eq!(words, [0, 0]);
    }

    // (c) Single-result returns: CKR_OK reads exactly one word; every other
    // RV, denied authority and refused authorization read nothing.
    for (name, ptr) in [
        ("C_CreateObject", 0xC000u64),
        ("C_CopyObject", 0xC100u64),
        ("C_GenerateKey", 0xC200u64),
        ("C_DeriveKey", 0xC400u64),
        ("C_UnwrapKey", 0xC300u64),
        ("C_EncapsulateKey", 0xC500u64),
        ("C_DecapsulateKey", 0xC600u64),
    ] {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            target.borrow_mut().set_word(ptr, 0x777);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [true, false],
                [ptr, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(
                verdict.statuses,
                [hst::VALUE, hst::ABSENT],
                "{name} {layout:?}"
            );
            assert_eq!(words, [0x777, 0], "{name} {layout:?}");
            assert_eq!(verdict.object_flags, 0, "{name} {layout:?}");
            assert_log(&target, &[(READ_WORD, ptr, w)]);

            // Zero and unreadable cells carry finite statuses, never values.
            let target = fresh(w);
            target.borrow_mut().set_word(ptr, 0);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [true, false],
                [ptr, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(verdict.statuses[0], hst::INVALID_ZERO, "{name} {layout:?}");
            assert_eq!(words[0], 0, "{name} {layout:?}");

            let target = fresh(w);
            target.borrow_mut().set_fail(ptr);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [true, false],
                [ptr, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(verdict.statuses[0], hst::UNREADABLE, "{name} {layout:?}");
            assert_eq!(words[0], 0);
            assert_eq!(verdict.object_flags, 0, "single results never partial");

            // Null pointers are not dereferenced.
            let target = fresh(w);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [true, false],
                [0, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(verdict.statuses[0], hst::UNREADABLE, "{name} null");
            assert_eq!(words[0], 0);
            assert_log(&target, &[]);

            // Every non-OK RV refuses without reading.
            for rv in ERROR_RVS
                .iter()
                .copied()
                .chain(core::iter::once(CKR_PENDING))
            {
                let target = fresh(w);
                target.borrow_mut().set_word(ptr, 0x777);
                let (verdict, words) = capture_return_handles(
                    [true, false],
                    [true, false],
                    [ptr, 0],
                    rv,
                    ReturnAuthority::AUTHORIZED,
                    layout,
                    word_reader(&target),
                );
                assert_eq!(
                    verdict.statuses,
                    [hst::PROTOCOL_UNAVAILABLE, hst::ABSENT],
                    "{name} rv {rv:#x}"
                );
                assert_eq!(words, [0, 0], "{name} rv {rv:#x}");
                assert_log(&target, &[]);
            }
            // Denied ownership/phase reads nothing. Continuity stays
            // joined here: these cases deny on owner/phase only.
            for authority in [
                ReturnAuthority {
                    owner_live: false,
                    phase_ready: true,
                    continuity_joined: true,
                },
                ReturnAuthority {
                    owner_live: true,
                    phase_ready: false,
                    continuity_joined: true,
                },
                ReturnAuthority {
                    owner_live: false,
                    phase_ready: false,
                    continuity_joined: true,
                },
            ] {
                let target = fresh(w);
                target.borrow_mut().set_word(ptr, 0x777);
                let (verdict, _) = capture_return_handles(
                    [true, false],
                    [true, false],
                    [ptr, 0],
                    CKR_OK,
                    authority,
                    layout,
                    word_reader(&target),
                );
                assert_eq!(
                    verdict.statuses,
                    [hst::PROTOCOL_UNAVAILABLE, hst::ABSENT],
                    "{name} teardown"
                );
                assert_log(&target, &[]);
            }
            // Refused authorization (Derive guard detail in its own test)
            // reads nothing and flags the unavailable protocol.
            let target = fresh(w);
            target.borrow_mut().set_word(ptr, 0x777);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [false, false],
                [ptr, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(
                verdict.statuses,
                [hst::PROTOCOL_UNAVAILABLE, hst::ABSENT],
                "{name} refused"
            );
            assert_eq!(words, [0, 0]);
            assert_eq!(verdict.object_flags, ofl::UNAVAILABLE_RESULT);
            assert_log(&target, &[]);
        }
    }
    // Families without results never read, whatever scalars arrive.
    for name in [
        "C_DestroyObject",
        "C_GetObjectSize",
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_EncryptInit",
        "C_WrapKey",
        "C_SetOperationState",
        "C_DigestKey",
    ] {
        let target = fresh_lp64();
        let (verdict, words) = capture_return_handles(
            [false, false],
            [false, false],
            [0xC000, 0xC008],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::ABSENT, hst::ABSENT], "{name}");
        assert_eq!(words, [0, 0], "{name}");
        assert_eq!(verdict.object_flags, 0, "{name}");
        assert_log(&target, &[]);
    }

    // (d) GenerateKeyPair: independence is proven before either read.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // Distinct values from disjoint spans: two reads, in order.
        let (r0, r1) = (0xC500u64, 0xC600u64);
        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x101);
        target.borrow_mut().set_word(r1, 0x202);
        let (verdict, words) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r1],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::VALUE, hst::VALUE], "{layout:?}");
        assert_eq!(words, [0x101, 0x202], "{layout:?}");
        assert_eq!(verdict.object_flags, 0, "{layout:?}");
        assert_log(&target, &[(READ_WORD, r0, w), (READ_WORD, r1, w)]);

        // Adjacent spans are disjoint and valid.
        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x101);
        target.borrow_mut().set_word(r0 + w, 0x202);
        let (verdict, words) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r0 + w],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::VALUE, hst::VALUE], "adjacent");
        assert_eq!(words, [0x101, 0x202]);

        // Equal nonzero handles invalidate both (reads happened first).
        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x303);
        target.borrow_mut().set_word(r1, 0x303);
        let (verdict, words) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r1],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(
            verdict.statuses,
            [hst::DUPLICATE, hst::DUPLICATE],
            "{layout:?} duplicate"
        );
        assert_eq!(words, [0, 0]);
        assert_eq!(verdict.object_flags, ofl::DUPLICATE_RESULT);
        assert_log(&target, &[(READ_WORD, r0, w), (READ_WORD, r1, w)]);

        // Overlapping spans invalidate both before either read.
        for delta in [0u64, 1, w - 1] {
            let target = fresh(w);
            target.borrow_mut().set_word(r0, 0x101);
            target.borrow_mut().set_word(r0 + delta, 0x202);
            let (verdict, words) = capture_return_handles(
                [true, true],
                [true, true],
                [r0, r0 + delta],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(
                verdict.statuses,
                [hst::ALIAS, hst::ALIAS],
                "{layout:?} overlap +{delta}"
            );
            assert_eq!(words, [0, 0]);
            assert_eq!(verdict.object_flags, ofl::ALIAS);
            assert_log(&target, &[]);
        }
        // Disjoint neighbors stay independent.
        for delta in [w, w + 1] {
            let target = fresh(w);
            target.borrow_mut().set_word(r0, 0x101);
            target.borrow_mut().set_word(r0 + delta, 0x202);
            let (verdict, words) = capture_return_handles(
                [true, true],
                [true, true],
                [r0, r0 + delta],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(
                verdict.statuses,
                [hst::VALUE, hst::VALUE],
                "{layout:?} disjoint +{delta}"
            );
            assert_eq!(words, [0x101, 0x202]);
        }

        // One readable member yields an explicitly partial result.
        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x101);
        target.borrow_mut().set_fail(r1);
        let (verdict, words) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r1],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::VALUE, hst::UNREADABLE]);
        assert_eq!(words, [0x101, 0]);
        assert_eq!(verdict.object_flags, ofl::PARTIAL_RESULT);

        let target = fresh(w);
        target.borrow_mut().set_fail(r0);
        target.borrow_mut().set_word(r1, 0x202);
        let (verdict, words) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r1],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::UNREADABLE, hst::VALUE]);
        assert_eq!(words, [0, 0x202]);
        assert_eq!(verdict.object_flags, ofl::PARTIAL_RESULT);

        // Zero and null siblings are partial, never invented.
        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x101);
        target.borrow_mut().set_word(r1, 0);
        let (verdict, _) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r1],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::VALUE, hst::INVALID_ZERO]);
        assert_eq!(verdict.object_flags, ofl::PARTIAL_RESULT);

        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x101);
        let (verdict, words) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, 0],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::VALUE, hst::UNREADABLE]);
        assert_eq!(words, [0x101, 0]);
        assert_eq!(verdict.object_flags, ofl::PARTIAL_RESULT);
        assert_log(&target, &[(READ_WORD, r0, w)]);

        // Both null: unreadable pair, and no partial without a value.
        let target = fresh(w);
        let (verdict, _) = capture_return_handles(
            [true, true],
            [true, true],
            [0, 0],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses, [hst::UNREADABLE, hst::UNREADABLE]);
        assert_eq!(verdict.object_flags, 0);
        assert_log(&target, &[]);

        // Pair RV/authority/authorization gates read nothing.
        for rv in ERROR_RVS
            .iter()
            .copied()
            .chain(core::iter::once(CKR_PENDING))
        {
            let target = fresh(w);
            target.borrow_mut().set_word(r0, 0x101);
            target.borrow_mut().set_word(r1, 0x202);
            let (verdict, words) = capture_return_handles(
                [true, true],
                [true, true],
                [r0, r1],
                rv,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(
                verdict.statuses,
                [hst::PROTOCOL_UNAVAILABLE, hst::PROTOCOL_UNAVAILABLE],
                "pair rv {rv:#x}"
            );
            assert_eq!(words, [0, 0]);
            assert_log(&target, &[]);
        }
        let target = fresh(w);
        target.borrow_mut().set_word(r0, 0x101);
        target.borrow_mut().set_word(r1, 0x202);
        let (verdict, _) = capture_return_handles(
            [true, true],
            [true, true],
            [r0, r1],
            CKR_OK,
            ReturnAuthority {
                owner_live: false,
                phase_ready: true,
                continuity_joined: true,
            },
            layout,
            word_reader(&target),
        );
        assert_eq!(
            verdict.statuses,
            [hst::PROTOCOL_UNAVAILABLE, hst::PROTOCOL_UNAVAILABLE]
        );
        assert_log(&target, &[]);
    }

    // (e) Result-span edges: inclusive last byte, no wrap, ia32 range.
    let target = fresh_lp64();
    target.borrow_mut().set_word(u64::MAX - 7, 0x909);
    let (verdict, words) = capture_return_handles(
        [true, false],
        [true, false],
        [u64::MAX - 7, 0],
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        word_reader(&target),
    );
    assert_eq!(verdict.statuses[0], hst::VALUE);
    assert_eq!(words[0], 0x909);
    for bad in [u64::MAX - 6, u64::MAX - 1, u64::MAX] {
        let target = fresh_lp64();
        let (verdict, words) = capture_return_handles(
            [true, false],
            [true, false],
            [bad, 0],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses[0], hst::INVALID_SPAN, "ptr {bad:#x}");
        assert_eq!(words[0], 0);
        assert_log(&target, &[]);
    }
    let target = fresh_ia32();
    target.borrow_mut().set_word(0xFFFF_FFFC, 0x909);
    let (verdict, words) = capture_return_handles(
        [true, false],
        [true, false],
        [0xFFFF_FFFC, 0],
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Ilp32,
        word_reader(&target),
    );
    assert_eq!(verdict.statuses[0], hst::VALUE);
    assert_eq!(words[0], 0x909);
    for bad in [0xFFFF_FFFDu64, 0xFFFF_FFFE, 0xFFFF_FFFF, 0x1_0000_0000] {
        let target = fresh_ia32();
        let (verdict, _) = capture_return_handles(
            [true, false],
            [true, false],
            [bad, 0],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Ilp32,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses[0], hst::INVALID_SPAN, "ptr {bad:#x}");
        assert_log(&target, &[]);
    }
    // A high-bit word where ia32 allows none is refused, never emitted.
    let target = fresh_ia32();
    target.borrow_mut().set_word(0xC000, 0x1_0000_0007);
    let (verdict, words) = capture_return_handles(
        [true, false],
        [true, false],
        [0xC000, 0],
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Ilp32,
        word_reader(&target),
    );
    assert_eq!(verdict.statuses[0], hst::INVALID_SPAN);
    assert_eq!(words[0], 0);

    // (f) Entry template authorization by family and Derive guard.
    let accepted = DeriveEntry::Accepted(ScalarDeriveMechanism::DhPkcs);
    let scalars = [(0x1000u64, 3u64), (0x2000u64, 4u64)];
    for name in [
        "C_CreateObject",
        "C_CopyObject",
        "C_GenerateKey",
        "C_UnwrapKey",
        "C_GetAttributeValue",
    ] {
        assert_eq!(
            authorize_entry_templates(fid(name), scalars, DeriveEntry::Unavailable),
            [Some(scalars[0]), None],
            "{name}"
        );
    }
    assert_eq!(
        authorize_entry_templates(fid("C_GenerateKeyPair"), scalars, DeriveEntry::Unavailable),
        [Some(scalars[0]), Some(scalars[1])]
    );
    assert_eq!(
        authorize_entry_templates(fid("C_DeriveKey"), scalars, accepted),
        [Some(scalars[0]), None]
    );
    assert_eq!(
        authorize_entry_templates(fid("C_DeriveKey"), scalars, DeriveEntry::Unavailable),
        [None, None]
    );
    for name in [
        "C_DestroyObject",
        "C_GetObjectSize",
        "C_SetAttributeValue",
        "C_EncryptInit",
        "C_DecryptInit",
        "C_SignInit",
        "C_SignRecoverInit",
        "C_VerifyInit",
        "C_VerifyRecoverInit",
        "C_MessageEncryptInit",
        "C_MessageDecryptInit",
        "C_MessageSignInit",
        "C_MessageVerifyInit",
        "C_VerifySignatureInit",
        "C_DigestKey",
        "C_WrapKey",
        "C_SetOperationState",
        "C_FindObjects",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
    ] {
        assert_eq!(
            authorize_entry_templates(fid(name), scalars, accepted),
            [None, None],
            "{name} reads no template"
        );
    }
    for name in UNSUPPORTED_NAMES {
        assert_eq!(
            authorize_entry_templates(fid(name), scalars, accepted),
            [None, None],
            "{name}"
        );
    }
    for ordinal in [104u32, 105, u32::MAX] {
        assert_eq!(
            authorize_entry_templates(ordinal, scalars, accepted),
            [None, None]
        );
    }
}

// Mutation caught: a cancelled unrelated key leaking an object/access/key-use
// fact, or cancellation suppressing inputs it must not touch.
#[test]
fn object_producer_null_cancel_suppresses_key() {
    const KEY: u64 = 0x9E17_9E17;
    const INITS: &[&str] = &[
        "C_EncryptInit",
        "C_DecryptInit",
        "C_SignInit",
        "C_SignRecoverInit",
        "C_VerifyInit",
        "C_VerifyRecoverInit",
        "C_MessageEncryptInit",
        "C_MessageDecryptInit",
        "C_MessageSignInit",
        "C_MessageVerifyInit",
        "C_VerifySignatureInit",
    ];
    assert_eq!(INITS.len(), 11);
    for name in INITS {
        let function = fid(name);
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let (entry, words) = capture_entry_inputs(function, [Some(KEY), Some(0xBEEF)], layout);
            assert!(entry.supported, "{name}");
            assert_eq!(entry.statuses, [hst::VALUE, hst::ABSENT], "{name}");
            assert_eq!(words, [KEY, 0], "{name}");

            // Successful cancellation suppresses the unrelated key fact.
            let (cancelled, cancelled_words) =
                apply_null_mechanism_cancel(true, true, entry, words);
            assert_eq!(
                cancelled.statuses,
                [hst::SUPPRESSED, hst::ABSENT],
                "{name} {layout:?}"
            );
            assert_eq!(cancelled_words, [0, 0], "{name} {layout:?}");
            assert_eq!(
                cancelled.object_flags,
                ofl::NULL_MECHANISM_CANCEL,
                "{name} {layout:?}"
            );

            // Without eligibility or observation the key fact survives.
            for (eligible, observed) in [(true, false), (false, true), (false, false)] {
                let (kept, kept_words) =
                    apply_null_mechanism_cancel(eligible, observed, entry, words);
                assert_eq!(kept, entry, "{name} {eligible}/{observed}");
                assert_eq!(kept_words, words, "{name} {eligible}/{observed}");
            }
        }
    }
    // Eligibility is S1's flag as data: ineligible families ignore even an
    // observed transition, and non-value inputs have no key fact to suppress.
    for name in [
        "C_DestroyObject",
        "C_GetObjectSize",
        "C_DigestKey",
        "C_WrapKey",
        "C_SetOperationState",
    ] {
        let (entry, words) =
            capture_entry_inputs(fid(name), [Some(KEY), Some(KEY)], LinuxLayout::Lp64);
        let (kept, kept_words) = apply_null_mechanism_cancel(false, true, entry, words);
        assert_eq!(kept, entry, "{name}");
        assert_eq!(kept_words, words, "{name}");
    }
    let function = fid("C_EncryptInit");
    let (entry, words) = capture_entry_inputs(function, [None, None], LinuxLayout::Lp64);
    let (cancelled, cancelled_words) = apply_null_mechanism_cancel(true, true, entry, words);
    assert_eq!(cancelled.statuses, [hst::UNREADABLE, hst::ABSENT]);
    assert_eq!(cancelled_words, [0, 0]);
    assert_eq!(
        cancelled.object_flags,
        ofl::ARG_READ_FAILURE | ofl::NULL_MECHANISM_CANCEL
    );
    let (entry, words) = capture_entry_inputs(function, [Some(0), None], LinuxLayout::Lp64);
    let (cancelled, _) = apply_null_mechanism_cancel(true, true, entry, words);
    assert_eq!(cancelled.statuses, [hst::INVALID_ZERO, hst::ABSENT]);
    // Cancellation is idempotent and preserves unrelated flags.
    let (entry, words) = capture_entry_inputs(function, [Some(KEY), None], LinuxLayout::Lp64);
    let (once, once_words) = apply_null_mechanism_cancel(true, true, entry, words);
    let (twice, twice_words) = apply_null_mechanism_cancel(true, true, once, once_words);
    assert_eq!(twice, once);
    assert_eq!(twice_words, once_words);
    assert_eq!(twice.statuses[0], hst::SUPPRESSED);
}

const DERIVE_POSITIVES: &[(u64, ScalarDeriveMechanism, u8)] = &[
    (0x21, ScalarDeriveMechanism::DhPkcs, 1),
    (0x393, ScalarDeriveMechanism::Sha256, 2),
    (0x1050, ScalarDeriveMechanism::Ecdh1, 3),
    (0x1051, ScalarDeriveMechanism::Ecdh1Cofactor, 4),
    // R2 new-site reviewed rows: HKDF derive/data and concatenation.
    (0x402a, ScalarDeriveMechanism::HkdfDerive, 5),
    (0x402b, ScalarDeriveMechanism::HkdfData, 6),
    (0x360, ScalarDeriveMechanism::ConcatBaseAndKey, 7),
];

/// Successful ignored-`phKey` standards (SSL3/TLS12/WTLS key-material or PRF
/// results outside `phKey`) plus unknown/unrepresentable mechanisms.
const DERIVE_IGNORED: &[u64] = &[
    0x372,
    0x3e1,
    0x3d3,
    0x3d4,
    0x3d5,
    0,
    0x20,
    0x22,
    0x392,
    0x394,
    0x104F,
    0x1052,
    0x8000_0000,
    u32::MAX as u64,
    u64::MAX,
];
