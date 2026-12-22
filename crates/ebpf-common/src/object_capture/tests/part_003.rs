
// Mutation caught: any `phKey`/template/no-read bypass of the Derive guard:
// a positively identified scalar-result mechanism is required at entry and
// re-proven from existing return evidence, with no extra mechanism read.
#[test]
fn object_producer_derive_guard_precedes_all_reads() {
    use capture::{MECHANISM_NONE, MECHANISM_NULL, MECHANISM_UNREADABLE, MECHANISM_VALUE};
    const MECH: u64 = 0xD000;
    const OUT5: u64 = 0xC400;
    const PHKEY_SENTINEL: u64 = 0xDEAD_BEEF;
    let derive = fid("C_DeriveKey");

    // (a) All seven positives on both layouts: exactly one entry word read
    // (nested parameter canaries untouched), retention, template access,
    // matching return evidence and one `phKey` read.
    for (mechanism, expected, code) in DERIVE_POSITIVES {
        assert_eq!(derive_mechanism_code(*expected), *mechanism);
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            target.borrow_mut().set_word(MECH, *mechanism);
            target.borrow_mut().set_word(MECH + w, 0xCA1A_CAFE);
            target.borrow_mut().set_word(MECH + 2 * w, 0xCA2A_CAFE);
            let (entry, retained) = capture_derive_entry(MECH, OUT5, layout, word_reader(&target));
            assert_eq!(entry, DeriveEntry::Accepted(*expected), "{layout:?}");
            assert_eq!(entry.code(), *code);
            assert_eq!(retained, Some(OUT5));
            assert_log(&target, &[(READ_WORD, MECH, w)]);
            assert_no_read_of(&target, MECH + w);
            assert_no_read_of(&target, MECH + 2 * w);

            let scalars = [(0x1000u64, 2u64), (0u64, 0u64)];
            assert_eq!(
                authorize_entry_templates(derive, scalars, entry),
                [Some(scalars[0]), None],
                "accepted entry authorizes the request template"
            );

            assert!(
                authorize_derive_return(entry, CKR_OK, MECHANISM_VALUE, *mechanism),
                "{mechanism:#x} {layout:?}"
            );
            let target = fresh(w);
            target.borrow_mut().set_word(OUT5, 0xD817);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [true, false],
                [OUT5, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(verdict.statuses, [hst::VALUE, hst::ABSENT]);
            assert_eq!(words, [0xD817, 0]);
            assert_eq!(verdict.object_flags, 0);
            // The return log holds only the `phKey` read: authorization took
            // existing evidence as data, with no extra mechanism read.
            assert_log(&target, &[(READ_WORD, OUT5, w)]);
        }
    }
    assert_eq!(DeriveEntry::Unavailable.code(), 0);

    // (b) Ignored standards and unknowns: one guard read, then nothing. A
    // readable nonzero `phKey` sentinel gets no exception.
    for mechanism in DERIVE_IGNORED {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            target.borrow_mut().set_word(MECH, *mechanism);
            let (entry, retained) = capture_derive_entry(MECH, OUT5, layout, word_reader(&target));
            assert_eq!(entry, DeriveEntry::Unavailable, "{mechanism:#x} {layout:?}");
            assert_eq!(retained, None, "{mechanism:#x} {layout:?}");
            assert_log(&target, &[(READ_WORD, MECH, w)]);
            let scalars = [(0x1000u64, 2u64), (0u64, 0u64)];
            assert_eq!(
                authorize_entry_templates(derive, scalars, entry),
                [None, None],
                "{mechanism:#x}: entry refusal authorizes no template access"
            );
            assert!(
                !authorize_derive_return(entry, CKR_OK, MECHANISM_VALUE, *mechanism),
                "{mechanism:#x}"
            );
            let target = fresh(w);
            target.borrow_mut().set_word(OUT5, PHKEY_SENTINEL);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [false, false],
                [OUT5, 0],
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert_eq!(verdict.statuses[0], hst::PROTOCOL_UNAVAILABLE);
            assert_eq!(words[0], 0);
            assert_eq!(verdict.object_flags, ofl::UNAVAILABLE_RESULT);
            assert_log(&target, &[]);
            assert_no_read_of(&target, OUT5);
        }
    }

    // (c) High-bit mechanism IDs are not the named mechanisms.
    for (mechanism, _, _) in DERIVE_POSITIVES {
        for high in [1u64 << 16, 1u64 << 32] {
            for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
                let w = layout.word_bytes() as u64;
                let target = fresh(w);
                target.borrow_mut().set_word(MECH, mechanism | high);
                let (entry, retained) =
                    capture_derive_entry(MECH, OUT5, layout, word_reader(&target));
                assert_eq!(
                    entry,
                    DeriveEntry::Unavailable,
                    "{mechanism:#x} | {high:#x} {layout:?}"
                );
                assert_eq!(retained, None);
                assert_log(&target, &[(READ_WORD, MECH, w)]);
                // A matching high-bit return scalar is still not a match.
                let accepted = DeriveEntry::Accepted(derive_entry_mechanism(*mechanism).unwrap());
                assert!(!authorize_derive_return(
                    accepted,
                    CKR_OK,
                    MECHANISM_VALUE,
                    mechanism | high
                ));
            }
        }
    }

    // (d) Null, unreadable and out-of-span mechanism evidence.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        let (entry, retained) = capture_derive_entry(0, OUT5, layout, word_reader(&target));
        assert_eq!(entry, DeriveEntry::Unavailable, "null {layout:?}");
        assert_eq!(retained, None);
        assert_log(&target, &[]);

        let target = fresh(w);
        target.borrow_mut().set_fail(MECH);
        let (entry, retained) = capture_derive_entry(MECH, OUT5, layout, word_reader(&target));
        assert_eq!(entry, DeriveEntry::Unavailable, "unreadable {layout:?}");
        assert_eq!(retained, None);
        assert_log(&target, &[(READ_WORD, MECH, w)]);
    }
    for bad in [u64::MAX - 6, u64::MAX] {
        let target = fresh_lp64();
        let (entry, retained) =
            capture_derive_entry(bad, OUT5, LinuxLayout::Lp64, word_reader(&target));
        assert_eq!(entry, DeriveEntry::Unavailable, "span {bad:#x}");
        assert_eq!(retained, None);
        assert_log(&target, &[]);
    }
    for bad in [0xFFFF_FFFDu64, 0x1_0000_0000] {
        let target = fresh_ia32();
        let (entry, retained) =
            capture_derive_entry(bad, OUT5, LinuxLayout::Ilp32, word_reader(&target));
        assert_eq!(entry, DeriveEntry::Unavailable, "ia32 span {bad:#x}");
        assert_eq!(retained, None);
        assert_log(&target, &[]);
    }
    // A null arg-5 scalar is retained (not read) on acceptance, then maps to
    // an unreadable result without a dereference.
    let target = fresh_lp64();
    target.borrow_mut().set_word(MECH, 0x21);
    let (entry, retained) = capture_derive_entry(MECH, 0, LinuxLayout::Lp64, word_reader(&target));
    assert!(matches!(entry, DeriveEntry::Accepted(_)));
    assert_eq!(retained, Some(0));
    let target = fresh_lp64();
    let (verdict, _) = capture_return_handles(
        [true, false],
        [true, false],
        [0, 0],
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        word_reader(&target),
    );
    assert_eq!(verdict.statuses[0], hst::UNREADABLE);
    assert_log(&target, &[]);

    // (e) Changed or missing return evidence discards the association
    // without reading `phKey`; non-OK RVs never authorize.
    let accepted = DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1);
    for (status, scalar, label) in [
        (MECHANISM_VALUE, 0x1051u64, "changed mechanism"),
        (MECHANISM_VALUE, 0x1050 | (1 << 16), "high-bit return"),
        (MECHANISM_VALUE, 0u64, "zero return"),
        (MECHANISM_NONE, 0x1050u64, "missing evidence"),
        (MECHANISM_NULL, 0x1050u64, "null evidence"),
        (MECHANISM_UNREADABLE, 0x1050u64, "unreadable evidence"),
        (0xFFu32, 0x1050u64, "unknown status"),
    ] {
        assert!(
            !authorize_derive_return(accepted, CKR_OK, status, scalar),
            "{label}"
        );
        let target = fresh_lp64();
        target.borrow_mut().set_word(OUT5, PHKEY_SENTINEL);
        let (verdict, words) = capture_return_handles(
            [true, false],
            [false, false],
            [OUT5, 0],
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses[0], hst::PROTOCOL_UNAVAILABLE, "{label}");
        assert_eq!(words[0], 0, "{label}");
        assert_log(&target, &[]);
    }
    for rv in ERROR_RVS
        .iter()
        .copied()
        .chain(core::iter::once(CKR_PENDING))
    {
        assert!(
            !authorize_derive_return(accepted, rv, MECHANISM_VALUE, 0x1050),
            "rv {rv:#x}"
        );
    }
    assert!(!authorize_derive_return(
        DeriveEntry::Unavailable,
        CKR_OK,
        MECHANISM_VALUE,
        0x1050
    ));
}

/// Test-only inversion of `derive_mechanism_code` over the closed set.
fn derive_entry_mechanism(code: u64) -> Option<ScalarDeriveMechanism> {
    for (mechanism, expected, _) in DERIVE_POSITIVES {
        if *mechanism == code {
            return Some(*expected);
        }
    }
    None
}

// Mutation caught: any unbounded Find read, skipped count/capacity/span
// check, missed count-array alias, silent truncation or lost count race.
#[test]
fn object_producer_find_zero_eight_nine_and_races() {
    const ARRAY: u64 = 0xA000;
    const COUNT: u64 = 0xB000;
    const HANDLES: [u64; 9] = [
        0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006, 0x1007, 0x1008, 0x1009,
    ];

    // (a) Zero reads no array (count read plus its stability reread); eight
    // fills the batch; nine truncates to eight without touching the ninth.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 0);
        let (verdict, words) = capture_find_return(
            ARRAY,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(verdict.valid, "zero {layout:?}");
        assert_eq!(verdict.len, 0);
        assert_eq!(verdict.flags, 0);
        assert_eq!(verdict.statuses, [hst::ABSENT; 8]);
        assert_eq!(words, [0; 8]);
        assert_log(&target, &[(READ_WORD, COUNT, w), (READ_WORD, COUNT, w)]);

        // Zero stays zero even with a null array pointer.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 0);
        let (verdict, _) = capture_find_return(
            0,
            0,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(verdict.valid, "null zero {layout:?}");
        assert_eq!(verdict.len, 0);
        assert_log(&target, &[(READ_WORD, COUNT, w), (READ_WORD, COUNT, w)]);

        // Eight: literal element addresses on both layouts.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 8);
        for (i, handle) in HANDLES[..8].iter().enumerate() {
            target.borrow_mut().set_word(ARRAY + i as u64 * w, *handle);
        }
        let (verdict, words) = capture_find_return(
            ARRAY,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(verdict.valid, "eight {layout:?}");
        assert_eq!(verdict.len, 8);
        assert_eq!(verdict.flags, 0);
        assert_eq!(verdict.statuses, [hst::VALUE; 8]);
        assert_eq!(words, HANDLES[..8], "eight {layout:?}");
        let mut expected = [(0u8, 0u64, 0u64); 10];
        expected[0] = (READ_WORD, COUNT, w);
        for i in 0..8 {
            expected[1 + i] = (READ_WORD, ARRAY + i as u64 * w, w);
        }
        expected[9] = (READ_WORD, COUNT, w);
        assert_log(&target, &expected);
        // The oracle pins the stride independently of production arithmetic.
        let literal: &[(u8, u64, u64)] = match layout {
            LinuxLayout::Lp64 => &[
                (READ_WORD, COUNT, 8),
                (READ_WORD, 0xA000, 8),
                (READ_WORD, 0xA008, 8),
                (READ_WORD, 0xA010, 8),
                (READ_WORD, 0xA018, 8),
                (READ_WORD, 0xA020, 8),
                (READ_WORD, 0xA028, 8),
                (READ_WORD, 0xA030, 8),
                (READ_WORD, 0xA038, 8),
                (READ_WORD, COUNT, 8),
            ],
            LinuxLayout::Ilp32 => &[
                (READ_WORD, COUNT, 4),
                (READ_WORD, 0xA000, 4),
                (READ_WORD, 0xA004, 4),
                (READ_WORD, 0xA008, 4),
                (READ_WORD, 0xA00C, 4),
                (READ_WORD, 0xA010, 4),
                (READ_WORD, 0xA014, 4),
                (READ_WORD, 0xA018, 4),
                (READ_WORD, 0xA01C, 4),
                (READ_WORD, COUNT, 4),
            ],
        };
        assert_log(&target, literal);

        // Nine: eight words, truncation flag, ninth element never read.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 9);
        for (i, handle) in HANDLES.iter().enumerate() {
            target.borrow_mut().set_word(ARRAY + i as u64 * w, *handle);
        }
        let (verdict, words) = capture_find_return(
            ARRAY,
            9,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(verdict.valid, "nine {layout:?}");
        assert_eq!(verdict.len, 8);
        assert_eq!(verdict.flags, ff::TRUNCATED);
        assert_eq!(verdict.statuses, [hst::VALUE; 8]);
        assert_eq!(words, HANDLES[..8]);
        assert_eq!(target.borrow().log().len(), 10, "nine reads are bounded");
        assert_no_read_of(&target, ARRAY + 8 * w);
    }

    // (b) Count above capacity permits no array read; huge counts refuse.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for (count, capacity) in [(9u64, 8u64), (1, 0), (8, 7), (u64::MAX, 8)] {
            let target = fresh(w);
            target.borrow_mut().set_word(COUNT, count);
            let (verdict, words) = capture_find_return(
                ARRAY,
                capacity,
                COUNT,
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert!(!verdict.valid, "count {count} cap {capacity} {layout:?}");
            assert_eq!(verdict.len, 0);
            assert_eq!(verdict.flags, ff::INVALID_COUNT);
            assert_eq!(verdict.statuses, [hst::ABSENT; 8]);
            assert_eq!(words, [0; 8]);
            assert_log(&target, &[(READ_WORD, COUNT, w)]);
        }
        // A huge count within a huge capacity still refuses: LP64 fails
        // span validation, while ia32 rejects the unrepresentable count.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, u64::MAX);
        let (verdict, _) = capture_find_return(
            ARRAY,
            u64::MAX,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "huge span {layout:?}");
        let expected = match layout {
            LinuxLayout::Lp64 => ff::INVALID_SPAN,
            LinuxLayout::Ilp32 => ff::INVALID_COUNT,
        };
        assert_eq!(verdict.flags, expected, "huge span {layout:?}");
        assert_log(&target, &[(READ_WORD, COUNT, w)]);
    }
    // An ia32 count above the 32-bit range is not a count.
    let target = fresh_ia32();
    target.borrow_mut().set_word(COUNT, 0x1_0000_0008);
    let (verdict, _) = capture_find_return(
        ARRAY,
        u64::MAX,
        COUNT,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Ilp32,
        word_reader(&target),
    );
    assert!(!verdict.valid);
    assert_eq!(verdict.flags, ff::INVALID_COUNT);
    assert_log(&target, &[(READ_WORD, COUNT, 4)]);

    // (c) Inclusive last byte: exact-fit spans read, wrap/range violations
    // refuse before any array access.
    let target = fresh_lp64();
    target.borrow_mut().set_word(COUNT, 1);
    target.borrow_mut().set_word(u64::MAX - 7, 0xE1);
    let (verdict, words) = capture_find_return(
        u64::MAX - 7,
        1,
        COUNT,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        word_reader(&target),
    );
    assert!(verdict.valid);
    assert_eq!(verdict.len, 1);
    assert_eq!(words[0], 0xE1);
    for (array, count) in [(u64::MAX - 6, 1u64), (u64::MAX - 15, 3), (0x1000, u64::MAX)] {
        let target = fresh_lp64();
        target.borrow_mut().set_word(COUNT, count);
        let (verdict, _) = capture_find_return(
            array,
            u64::MAX,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Lp64,
            word_reader(&target),
        );
        assert!(!verdict.valid, "array {array:#x} count {count}");
        assert_eq!(verdict.flags, ff::INVALID_SPAN);
        assert_log(&target, &[(READ_WORD, COUNT, 8)]);
    }
    let target = fresh_ia32();
    target.borrow_mut().set_word(COUNT, 2);
    target.borrow_mut().set_word(0xFFFF_FFF8, 0xE1);
    target.borrow_mut().set_word(0xFFFF_FFFC, 0xE2);
    let (verdict, words) = capture_find_return(
        0xFFFF_FFF8,
        2,
        COUNT,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Ilp32,
        word_reader(&target),
    );
    assert!(verdict.valid, "ia32 exact fit");
    assert_eq!(words[..2], [0xE1, 0xE2]);
    for (array, count) in [(0xFFFF_FFFCu64, 2u64), (0x1_0000_0000, 1)] {
        let target = fresh_ia32();
        target.borrow_mut().set_word(COUNT, count);
        let (verdict, _) = capture_find_return(
            array,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            LinuxLayout::Ilp32,
            word_reader(&target),
        );
        assert!(!verdict.valid, "ia32 array {array:#x}");
        assert_eq!(verdict.flags, ff::INVALID_SPAN);
        assert_log(&target, &[(READ_WORD, COUNT, 4)]);
    }

    // (d) Null count/array and count-array alias refuse; disjoint and zero
    // twins stay valid.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        let (verdict, _) = capture_find_return(
            ARRAY,
            8,
            0,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "null count {layout:?}");
        assert_eq!(verdict.flags, ff::INVALID_COUNT);
        assert_log(&target, &[]);

        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 3);
        let (verdict, _) = capture_find_return(
            0,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "null array {layout:?}");
        assert_eq!(verdict.flags, ff::INVALID_SPAN);
        assert_log(&target, &[(READ_WORD, COUNT, w)]);

        // The count word inside (or at the last byte of) the claimed array.
        for count_ptr in [ARRAY, ARRAY + w, ARRAY + 3 * w - 1] {
            let target = fresh(w);
            for i in 0..3u64 {
                target.borrow_mut().set_word(ARRAY + i * w, 0xF0 + i);
            }
            // Last write wins: the aliased count word reads 3 even where
            // it shares an address with a claimed element.
            target.borrow_mut().set_word(count_ptr, 3);
            let (verdict, words) = capture_find_return(
                ARRAY,
                8,
                count_ptr,
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert!(!verdict.valid, "alias {count_ptr:#x} {layout:?}");
            assert_eq!(verdict.flags, ff::COUNT_ALIAS);
            assert_eq!(words, [0; 8]);
            assert_log(&target, &[(READ_WORD, count_ptr, w)]);
        }
        // First byte past the array is disjoint.
        let target = fresh(w);
        let past = ARRAY + 3 * w;
        target.borrow_mut().set_word(past, 3);
        for i in 0..3u64 {
            target.borrow_mut().set_word(ARRAY + i * w, 0xF0 + i);
        }
        let (verdict, words) = capture_find_return(
            ARRAY,
            8,
            past,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(verdict.valid, "disjoint past-end {layout:?}");
        assert_eq!(verdict.len, 3);
        assert_eq!(words[..3], [0xF0, 0xF1, 0xF2]);
        // An empty claimed span cannot alias the count word.
        let target = fresh(w);
        target.borrow_mut().set_word(ARRAY, 0);
        let (verdict, _) = capture_find_return(
            ARRAY,
            8,
            ARRAY,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(verdict.valid, "zero self-alias {layout:?}");
        assert_eq!(verdict.len, 0);
    }
    // An unreadable count-word span is an invalid count, never a read.
    for (layout, bad) in [
        (LinuxLayout::Lp64, u64::MAX - 6),
        (LinuxLayout::Ilp32, 0xFFFF_FFFD),
    ] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        let (verdict, _) = capture_find_return(
            ARRAY,
            8,
            bad,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid);
        assert_eq!(verdict.flags, ff::INVALID_COUNT);
        assert_log(&target, &[]);
    }

    // (e) Per-element failure is unknown; neighbors stay usable.
    let target = fresh_lp64();
    target.borrow_mut().set_word(COUNT, 4);
    target.borrow_mut().set_word(ARRAY, 0x2001);
    target.borrow_mut().set_fail(ARRAY + 8);
    target.borrow_mut().set_word(ARRAY + 16, 0);
    target.borrow_mut().set_word(ARRAY + 24, 0x2004);
    let (verdict, words) = capture_find_return(
        ARRAY,
        8,
        COUNT,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        word_reader(&target),
    );
    assert!(verdict.valid, "partial batch stays valid");
    assert_eq!(verdict.len, 4);
    assert_eq!(verdict.flags, ff::UNREADABLE_ELEMENT);
    assert_eq!(
        verdict.statuses,
        [
            hst::VALUE,
            hst::UNREADABLE,
            hst::INVALID_ZERO,
            hst::VALUE,
            hst::ABSENT,
            hst::ABSENT,
            hst::ABSENT,
            hst::ABSENT
        ]
    );
    assert_eq!(words[..4], [0x2001, 0, 0, 0x2004]);
    assert_eq!(verdict.result_cell, (hst::PROTOCOL_UNAVAILABLE, 0));

    // (f) Changed counts discard the whole batch with only the changed flag.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // Stable counts validate; scripted index 4 is the reread after
        // three element reads (0, 1, 2, 3, then reread).
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 3);
        for i in 0..3u64 {
            target.borrow_mut().set_word(ARRAY + i * w, 0x300 + i);
        }
        target.borrow_mut().script_word(4, COUNT, 5);
        let (verdict, words) = capture_find_return(
            ARRAY,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "changed 3->5 {layout:?}");
        assert_eq!(verdict.len, 0);
        assert_eq!(verdict.flags, ff::CHANGED_COUNT);
        assert_eq!(verdict.statuses, [hst::ABSENT; 8]);
        assert_eq!(words, [0; 8]);

        // A changed count suppresses truncation: the validator forbids a
        // truncation flag with zero length.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 9);
        for i in 0..8u64 {
            target.borrow_mut().set_word(ARRAY + i * w, 0x300 + i);
        }
        target.borrow_mut().script_word(9, COUNT, 8);
        let (verdict, _) = capture_find_return(
            ARRAY,
            9,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "changed 9->8 {layout:?}");
        assert_eq!(verdict.flags, ff::CHANGED_COUNT);
        assert_eq!(verdict.flags & ff::TRUNCATED, 0);

        // A failed reread cannot prove stability: discard as changed.
        // Word reads are 0 (count), 1, 2 (elements), 3 (reread): only the
        // reread fails.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 2);
        target.borrow_mut().set_word(ARRAY, 0x301);
        target.borrow_mut().set_word(ARRAY + w, 0x302);
        target.borrow_mut().script_fail(3, COUNT);
        let (verdict, _) = capture_find_return(
            ARRAY,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "reread failure {layout:?}");
        assert_eq!(verdict.flags, ff::CHANGED_COUNT);

        // Zero racing to nonzero discards the empty batch.
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 0);
        target.borrow_mut().script_word(1, COUNT, 5);
        let (verdict, _) = capture_find_return(
            ARRAY,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid, "zero race {layout:?}");
        assert_eq!(verdict.flags, ff::CHANGED_COUNT);
    }

    // (g) Non-OK RVs and denied authority read nothing, with no flags.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for rv in ERROR_RVS
            .iter()
            .copied()
            .chain(core::iter::once(CKR_PENDING))
        {
            let target = fresh(w);
            target.borrow_mut().set_word(COUNT, 8);
            let (verdict, words) = capture_find_return(
                ARRAY,
                8,
                COUNT,
                rv,
                ReturnAuthority::AUTHORIZED,
                layout,
                word_reader(&target),
            );
            assert!(!verdict.valid, "rv {rv:#x} {layout:?}");
            assert_eq!(verdict.len, 0);
            assert_eq!(verdict.flags, 0);
            assert_eq!(words, [0; 8]);
            assert_log(&target, &[]);
        }
        let target = fresh(w);
        target.borrow_mut().set_word(COUNT, 8);
        let (verdict, _) = capture_find_return(
            ARRAY,
            8,
            COUNT,
            CKR_OK,
            ReturnAuthority {
                owner_live: true,
                phase_ready: false,
                continuity_joined: true,
            },
            layout,
            word_reader(&target),
        );
        assert!(!verdict.valid);
        assert_log(&target, &[]);
    }

    // (h) Find carries no single-handle result: the constant unavailable cell.
    let target = fresh_lp64();
    target.borrow_mut().set_word(COUNT, 1);
    target.borrow_mut().set_word(ARRAY, 0x777);
    let (verdict, _) = capture_find_return(
        ARRAY,
        8,
        COUNT,
        CKR_OK,
        ReturnAuthority::AUTHORIZED,
        LinuxLayout::Lp64,
        word_reader(&target),
    );
    assert!(verdict.valid);
    assert_eq!(verdict.result_cell, (hst::PROTOCOL_UNAVAILABLE, 0));
}
