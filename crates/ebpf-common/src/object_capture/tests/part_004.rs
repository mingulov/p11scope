
// Mutation caught: any narrowed comparison, skipped full-width check,
// unauthorized pointer/length read, missing span/alias/recheck rule or
// wrong finite value on the creation-request path.
#[test]
fn object_producer_attributes_full_width_and_no_read() {
    // (a) Span and address helpers against literal oracles.
    assert_eq!(
        attribute_table_span(0, LinuxLayout::Lp64),
        Some(0),
        "empty LP64"
    );
    assert_eq!(attribute_table_span(1, LinuxLayout::Lp64), Some(24));
    assert_eq!(attribute_table_span(8, LinuxLayout::Lp64), Some(192));
    assert_eq!(attribute_table_span(1, LinuxLayout::Ilp32), Some(12));
    assert_eq!(attribute_table_span(8, LinuxLayout::Ilp32), Some(96));
    assert_eq!(attribute_table_span(u64::MAX, LinuxLayout::Lp64), None);
    assert_eq!(
        attribute_table_span(u64::MAX / 24 + 1, LinuxLayout::Lp64),
        None
    );
    assert_eq!(
        validate_target_span(0x1000, 24, LinuxLayout::Lp64),
        Some(0x1018)
    );
    assert_eq!(validate_target_span(0, 0, LinuxLayout::Lp64), Some(0));
    assert_eq!(validate_target_span(0, 1, LinuxLayout::Lp64), None);
    assert_eq!(
        validate_target_span(u64::MAX - 7, 8, LinuxLayout::Lp64),
        Some(u64::MAX)
    );
    assert_eq!(
        validate_target_span(u64::MAX - 6, 8, LinuxLayout::Lp64),
        None
    );
    assert_eq!(
        validate_target_span(0xFFFF_FFFC, 4, LinuxLayout::Ilp32),
        Some(0x1_0000_0000)
    );
    assert_eq!(
        validate_target_span(0xFFFF_FFFD, 4, LinuxLayout::Ilp32),
        None
    );
    assert_eq!(
        validate_target_span(0x1_0000_0000, 1, LinuxLayout::Ilp32),
        None
    );
    assert_eq!(
        attribute_header_addresses(0x5000, 0, LinuxLayout::Lp64),
        Some((0x5000, 0x5008, 0x5010))
    );
    assert_eq!(
        attribute_header_addresses(0x5000, 1, LinuxLayout::Lp64),
        Some((0x5018, 0x5020, 0x5028))
    );
    assert_eq!(
        attribute_header_addresses(0x5000, 7, LinuxLayout::Lp64),
        Some((0x50A8, 0x50B0, 0x50B8))
    );
    assert_eq!(
        attribute_header_addresses(0x5000, 0, LinuxLayout::Ilp32),
        Some((0x5000, 0x5004, 0x5008))
    );
    assert_eq!(
        attribute_header_addresses(0x5000, 1, LinuxLayout::Ilp32),
        Some((0x500C, 0x5010, 0x5014))
    );
    assert_eq!(
        attribute_header_addresses(u64::MAX - 23, 1, LinuxLayout::Lp64),
        None
    );
    assert!(!spans_overlap(0x1000, 8, 0x1008, 8), "adjacent");
    assert!(spans_overlap(0x1000, 8, 0x1007, 8), "last byte");
    assert!(spans_overlap(0x1000, 8, 0x1000, 8), "identical");
    assert!(!spans_overlap(0x1000, 0, 0x1000, 8), "empty left");
    assert!(!spans_overlap(0x1000, 8, 0x2000, 0), "empty right");
    assert_eq!(unavailable_len(LinuxLayout::Lp64), u64::MAX);
    assert_eq!(unavailable_len(LinuxLayout::Ilp32), u32::MAX as u64);

    // (b) Every finite scalar value classifies on both layouts with an exact
    // seven-read log: selector, pointer, length, value, then the three-word
    // header recheck.
    const SCALARS: &[(u64, u8, &[u64])] = &[
        (SEL_CLASS, ak::CLASS, &[0, 1, 2, 3, 4]),
        (
            SEL_KEYTYPE,
            ak::KEY_TYPE,
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x10, 0x1f, 0x40, 0x41, 0x42, 0x49, 0x4a, 0x4b,
            ],
        ),
        (SEL_TOKEN, ak::TOKEN, &[0, 1]),
        (SEL_VALUELEN, ak::VALUE_LEN, &[12, 16, 24, 32, 48]),
        (
            SEL_MODBITS,
            ak::MODULUS_BITS,
            &[1024, 2048, 3072, 4096, 8192],
        ),
        // F16 (7.05 PQC) reviewed row: the CKP_* union 1..=12.
        (
            SEL_PARAMETER_SET,
            ak::PARAMETER_SET,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        ),
    ];
    for (selector, kind, values) in SCALARS {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            // Literal slot-0 header addresses pin the stride per layout.
            let (sel_addr, ptr_addr, len_addr) = match layout {
                LinuxLayout::Lp64 => (0x5000u64, 0x5008u64, 0x5010u64),
                LinuxLayout::Ilp32 => (0x5000u64, 0x5004u64, 0x5008u64),
            };
            for value in *values {
                let target = fresh(w);
                const BASE: u64 = 0x5000;
                const VAL: u64 = 0x9000;
                let len = if *kind == ak::TOKEN { 1 } else { w };
                prog_attr(&target, BASE, 0, w, *selector, VAL, len);
                if *kind == ak::TOKEN {
                    target.borrow_mut().set_bytes(VAL, &[*value as u8]);
                } else {
                    target.borrow_mut().set_word(VAL, *value);
                }
                let (mut read_word, mut read_bytes) = readers(&target);
                let outcome = inspect_request_template(
                    BASE,
                    1,
                    None,
                    layout,
                    &mut read_word,
                    &mut read_bytes,
                );
                assert_eq!(outcome.inspected, 1, "{selector:#x}={value}");
                assert_eq!(outcome.flags, alf::PRESENT, "{selector:#x}={value}");
                assert_eq!(outcome.object_flags, 0);
                assert_eq!(
                    outcome.cells[0],
                    AttrCell {
                        kind: *kind,
                        status: ast::VALUE,
                        value: *value as u16,
                    },
                    "{selector:#x}={value} {layout:?}"
                );
                assert_eq!(
                    outcome.cells[1],
                    AttrCell {
                        kind: 0,
                        status: 0,
                        value: 0
                    }
                );
                let value_read = if *kind == ak::TOKEN {
                    (READ_BYTES, VAL, 1)
                } else {
                    (READ_WORD, VAL, w)
                };
                assert_log(
                    &target,
                    &[
                        (READ_WORD, sel_addr, w),
                        (READ_WORD, ptr_addr, w),
                        (READ_WORD, len_addr, w),
                        value_read,
                        (READ_WORD, sel_addr, w),
                        (READ_WORD, ptr_addr, w),
                        (READ_WORD, len_addr, w),
                    ],
                );
            }
        }
    }
    // Scalar zero is a value by status, not by word: class/token/keytype 0.
    for (selector, kind) in [
        (SEL_CLASS, ak::CLASS),
        (SEL_TOKEN, ak::TOKEN),
        (SEL_KEYTYPE, ak::KEY_TYPE),
    ] {
        let target = fresh_lp64();
        let w = 8u64;
        let len = if kind == ak::TOKEN { 1 } else { w };
        prog_attr(&target, 0x5000, 0, w, selector, 0x9000, len);
        if kind == ak::TOKEN {
            target.borrow_mut().set_bytes(0x9000, &[0]);
        } else {
            target.borrow_mut().set_word(0x9000, 0);
        }
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome = inspect_request_template(
            0x5000,
            1,
            None,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(
            outcome.cells[0],
            AttrCell {
                kind,
                status: ast::VALUE,
                value: 0
            },
            "scalar zero {selector:#x}"
        );
    }
    // Accepted neighbors stay unsupported after a full read and recheck.
    for (selector, bad) in [
        (SEL_CLASS, 5u64),
        (SEL_CLASS, u64::MAX),
        (SEL_KEYTYPE, 0x05),
        (SEL_KEYTYPE, 0x11),
        (SEL_TOKEN, 2),
        (SEL_VALUELEN, 8),
        (SEL_VALUELEN, 64),
        (SEL_MODBITS, 512),
        (SEL_MODBITS, 1025),
    ] {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            let kind = match selector {
                SEL_CLASS => ak::CLASS,
                SEL_KEYTYPE => ak::KEY_TYPE,
                SEL_TOKEN => ak::TOKEN,
                SEL_VALUELEN => ak::VALUE_LEN,
                _ => ak::MODULUS_BITS,
            };
            let len = if kind == ak::TOKEN { 1 } else { w };
            prog_attr(&target, 0x5000, 0, w, selector, 0x9000, len);
            if kind == ak::TOKEN {
                target.borrow_mut().set_bytes(0x9000, &[bad as u8]);
            } else {
                target.borrow_mut().set_word(0x9000, bad);
            }
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(
                outcome.cells[0].status,
                ast::UNSUPPORTED,
                "{selector:#x}={bad:#x} {layout:?}"
            );
            assert_eq!(outcome.cells[0].kind, kind);
            assert_eq!(outcome.cells[0].value, 0);
            assert_eq!(target.borrow().log().len(), 7, "full read + recheck");
        }
    }

    // (c) Curves: exact bytes only, lengths 5/7/10/11, nothing else.
    for (bytes, curve) in [
        (EC_P256, 1u16),
        (EC_P384, 2),
        (EC_P521, 3),
        (EC_X25519_DRAFT, 4),
        (EC_X25519, 4),
        (EC_X448, 5),
        (EC_ED25519, 6),
        (EC_ED448, 7),
    ] {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            prog_attr(
                &target,
                0x5000,
                0,
                w,
                SEL_ECPARAMS,
                0x9000,
                bytes.len() as u64,
            );
            target.borrow_mut().set_bytes(0x9000, bytes);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(
                outcome.cells[0],
                AttrCell {
                    kind: ak::EC_PARAMS,
                    status: ast::VALUE,
                    value: curve,
                },
                "curve {curve} {layout:?}"
            );
            // The value read carries the exact bounded length, nothing more.
            let value_entry = target.borrow().log()[3];
            assert_eq!(value_entry, (READ_BYTES, 0x9000, bytes.len() as u64));
        }
    }
    // Mutated encodings and wrong lengths classify nothing.
    let mut bad_p256 = [0u8; 10];
    bad_p256.copy_from_slice(EC_P256);
    bad_p256[9] ^= 0x01;
    for len in [7u64, 10] {
        let target = fresh_lp64();
        prog_attr(&target, 0x5000, 0, 8, SEL_ECPARAMS, 0x9000, len);
        let bytes: &[u8] = if len == 10 { &bad_p256 } else { EC_P384 };
        let mut mutated = [0u8; 10];
        mutated[..bytes.len()].copy_from_slice(bytes);
        mutated[0] ^= 0x80;
        target
            .borrow_mut()
            .set_bytes(0x9000, &mutated[..bytes.len()]);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome = inspect_request_template(
            0x5000,
            1,
            None,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::UNSUPPORTED, "len {len}");
        assert_eq!(outcome.cells[0].value, 0);
    }
    for len in [0u64, 1, 6, 8, 9, 12, 16] {
        let target = fresh_lp64();
        prog_attr(&target, 0x5000, 0, 8, SEL_ECPARAMS, 0x9000, len);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome = inspect_request_template(
            0x5000,
            1,
            None,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::INVALID_LENGTH, "len {len}");
        assert_no_bytes_reads(&target);
    }

    // (d) Token reads are exactly one byte; word-sized token lengths refuse.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        prog_attr(&target, 0x5000, 0, w, SEL_TOKEN, 0x9000, 1);
        target.borrow_mut().set_bytes(0x9000, &[1]);
        target.borrow_mut().set_bytes(0x9001, &[0xBB]);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome =
            inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.cells[0].status, ast::VALUE);
        assert_eq!(outcome.cells[0].value, 1);
        let value_entry = target.borrow().log()[3];
        assert_eq!(value_entry, (READ_BYTES, 0x9000, 1), "{layout:?} one byte");
        assert_no_read_of(&target, 0x9001);
        for len in [0u64, 2, w, 8] {
            if len == 1 {
                continue;
            }
            let target = fresh(w);
            prog_attr(&target, 0x5000, 0, w, SEL_TOKEN, 0x9000, len);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(
                outcome.cells[0].status,
                ast::INVALID_LENGTH,
                "token len {len} {layout:?}"
            );
            assert_no_bytes_reads(&target);
        }
    }

    // (e) Unknown and excluded selectors: all-zero cell, selector read only.
    // No pointer or length field is touched.
    for selector in [0x0002u64, 0x0102, 0x0103, 0x0160, 0x0181, 0x9999, u64::MAX] {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            prog_attr(&target, 0x5000, 0, w, selector, 0x9000, w);
            target.borrow_mut().set_word(0x9000, 0x1234);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(
                outcome.cells[0],
                AttrCell {
                    kind: 0,
                    status: 0,
                    value: 0
                },
                "selector {selector:#x} {layout:?}"
            );
            assert_eq!(outcome.inspected, 1);
            assert_eq!(outcome.flags, alf::PRESENT);
            assert_log(&target, &[(READ_WORD, 0x5000, w)]);
        }
    }
    // Full-width selector equality: ORed high bits are unknown selectors.
    for (selector, _, _) in SCALARS {
        for high in [1u64 << 16, 1u64 << 32] {
            for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
                let w = layout.word_bytes() as u64;
                let target = fresh(w);
                prog_attr(&target, 0x5000, 0, w, selector | high, 0x9000, w);
                let (mut read_word, mut read_bytes) = readers(&target);
                let outcome = inspect_request_template(
                    0x5000,
                    1,
                    None,
                    layout,
                    &mut read_word,
                    &mut read_bytes,
                );
                assert_eq!(
                    outcome.cells[0],
                    AttrCell {
                        kind: 0,
                        status: 0,
                        value: 0
                    },
                    "{selector:#x}|{high:#x} {layout:?}"
                );
                assert_log(&target, &[(READ_WORD, 0x5000, w)]);
            }
        }
    }
    // High-bit values are read, then rejected; high-bit lengths refuse
    // before any value read.
    for high in [1u64 << 16, 1u64 << 32] {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let w = layout.word_bytes() as u64;
            let target = fresh(w);
            prog_attr(&target, 0x5000, 0, w, SEL_CLASS, 0x9000, w);
            target.borrow_mut().set_word(0x9000, 2 | high);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(outcome.cells[0].status, ast::UNSUPPORTED, "{high:#x}");
            assert_eq!(target.borrow().log().len(), 7);

            let target = fresh(w);
            prog_attr(&target, 0x5000, 0, w, SEL_CLASS, 0x9000, w | high);
            target.borrow_mut().set_word(0x9000, 2);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(outcome.cells[0].status, ast::INVALID_LENGTH, "{high:#x}");
            assert_eq!(target.borrow().log().len(), 3, "no value read");
            assert_no_read_of(&target, 0x9000);
        }
    }

    // (f) Null, wrong-length and out-of-span values are never read.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        prog_attr(&target, 0x5000, 0, w, SEL_CLASS, 0, w);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome =
            inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.cells[0].status, ast::UNAVAILABLE, "{layout:?} null");
        assert_eq!(outcome.cells[0].kind, ak::CLASS);
        assert_eq!(target.borrow().log().len(), 3);

        for len in [0u64, 1, w - 1, w + 1] {
            let target = fresh(w);
            prog_attr(&target, 0x5000, 0, w, SEL_MODBITS, 0x9000, len);
            target.borrow_mut().set_word(0x9000, 2048);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(0x5000, 1, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(
                outcome.cells[0].status,
                ast::INVALID_LENGTH,
                "len {len} {layout:?}"
            );
            assert_no_read_of(&target, 0x9000);
        }
    }
    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, u64::MAX - 6, 8);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        1,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::INVALID_SPAN);
    assert_no_read_of(&target, u64::MAX - 6);
    let target = fresh_ia32();
    prog_attr(&target, 0x5000, 0, 4, SEL_CLASS, 0xFFFF_FFFD, 4);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        1,
        None,
        LinuxLayout::Ilp32,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::INVALID_SPAN);

    // (g) Selected values overlapping inspected headers or each other are
    // aliases; adjacent spans stay valid. Neighbors stay usable.
    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x5008, 8);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        1,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::ALIAS, "value in headers");
    assert_eq!(outcome.object_flags, ofl::ALIAS);
    // 0x5008 is legitimately read as the header pointer word; the exact
    // three-read log proves no separate value read happened there.
    assert_log(
        &target,
        &[
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
        ],
    );

    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x4FF8, 8);
    target.borrow_mut().set_word(0x4FF8, 3);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        1,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::VALUE, "adjacent below valid");

    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&target, 0x5000, 1, 8, SEL_TOKEN, 0x9000, 1);
    target.borrow_mut().set_word(0x9000, 2);
    target.borrow_mut().set_bytes(0x9000, &[1]);
    prog_attr(&target, 0x5000, 2, 8, SEL_VALUELEN, 0x9010, 8);
    target.borrow_mut().set_word(0x9010, 24);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        3,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.inspected, 3);
    assert_eq!(outcome.cells[0].status, ast::ALIAS, "shared buffer left");
    assert_eq!(outcome.cells[1].status, ast::ALIAS, "shared buffer right");
    assert_eq!(outcome.cells[2].status, ast::VALUE, "neighbor usable");
    assert_eq!(outcome.cells[2].value, 24);
    assert_eq!(outcome.object_flags, ofl::ALIAS);
    assert_no_read_of(&target, 0x9000);

    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x9000, 8);
    prog_attr(&target, 0x5000, 1, 8, SEL_CLASS, 0x9008, 8);
    target.borrow_mut().set_word(0x9000, 1);
    target.borrow_mut().set_word(0x9008, 2);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        2,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::VALUE, "adjacent values left");
    assert_eq!(outcome.cells[1].status, ast::VALUE, "adjacent values right");
    assert_eq!(outcome.object_flags, 0);

    // (h) Post-read header rechecks discard races; header failures keep
    // neighbors. Word reads are T0 P0 L0 V0 T0' P0' L0' (indices 0..7).
    for (index, addr, value, label) in [
        (4u64, 0x5000u64, SEL_KEYTYPE, "selector flip"),
        (5, 0x5008, 0x9800, "pointer flip"),
        (6, 0x5010, 4, "length flip"),
    ] {
        let target = fresh_lp64();
        prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x9000, 8);
        target.borrow_mut().set_word(0x9000, 2);
        target.borrow_mut().script_word(index as usize, addr, value);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome = inspect_request_template(
            0x5000,
            1,
            None,
            LinuxLayout::Lp64,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.cells[0].status, ast::CHANGED, "{label}");
        assert_eq!(outcome.cells[0].value, 0);
        assert_eq!(outcome.object_flags, ofl::CHANGED_METADATA, "{label}");
    }
    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x9000, 8);
    target.borrow_mut().set_word(0x9000, 2);
    target.borrow_mut().script_fail(4, 0x5000);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        1,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].status, ast::UNREADABLE, "recheck failure");

    let target = fresh_lp64();
    target.borrow_mut().set_fail(0x5000);
    prog_attr(&target, 0x5000, 1, 8, SEL_CLASS, 0x9000, 8);
    target.borrow_mut().set_word(0x9000, 4);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        2,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.inspected, 2);
    assert_eq!(
        outcome.cells[0],
        AttrCell {
            kind: 0,
            status: 0,
            value: 0
        }
    );
    assert_eq!(outcome.cells[1].status, ast::VALUE);
    assert_eq!(outcome.flags, alf::PRESENT | alf::HEADER_READ_FAILURE);

    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_TOKEN, 0x9000, 1);
    target.borrow_mut().set_fail(0x5008);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        1,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.cells[0].kind, ak::TOKEN);
    assert_eq!(outcome.cells[0].status, ast::UNREADABLE);
    assert_eq!(outcome.flags, alf::PRESENT | alf::HEADER_READ_FAILURE);

    // (i) Count edges: empty, full, truncated, huge and null templates.
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for base in [0x5000u64, 0] {
            let target = fresh(w);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome =
                inspect_request_template(base, 0, None, layout, &mut read_word, &mut read_bytes);
            assert_eq!(outcome.inspected, 0, "empty {base:#x} {layout:?}");
            assert_eq!(outcome.flags, 0);
            assert_log(&target, &[]);
        }
        let target = fresh(w);
        for i in 0..8u64 {
            prog_attr(&target, 0x5000, i, w, SEL_CLASS, 0x9000 + i * 8, w);
            target.borrow_mut().set_word(0x9000 + i * 8, i % 5);
        }
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome =
            inspect_request_template(0x5000, 8, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.inspected, 8, "{layout:?}");
        assert_eq!(outcome.flags, alf::PRESENT, "eight is not truncated");

        let target = fresh(w);
        for i in 0..8u64 {
            prog_attr(&target, 0x5000, i, w, SEL_CLASS, 0x9000 + i * 8, w);
            target.borrow_mut().set_word(0x9000 + i * 8, i % 5);
        }
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome =
            inspect_request_template(0x5000, 9, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.inspected, 8, "nine {layout:?}");
        assert_eq!(outcome.flags, alf::PRESENT | alf::TRUNCATED);
        assert_no_read_of(&target, 0x5000 + 8 * 3 * w);

        let target = fresh(w);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome = inspect_request_template(
            0x5000,
            u64::MAX,
            None,
            layout,
            &mut read_word,
            &mut read_bytes,
        );
        assert_eq!(outcome.inspected, 0, "huge {layout:?}");
        assert_eq!(outcome.flags, alf::INVALID_SPAN);
        assert_log(&target, &[]);

        let target = fresh(w);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome = inspect_request_template(0, 3, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.inspected, 0, "null {layout:?}");
        assert_eq!(outcome.flags, alf::INVALID_SPAN);
        assert_log(&target, &[]);
    }

    // (j) Adapter encodings carry the exact classified bytes, zero-padded.
    let cell = AttrCell {
        kind: ak::KEY_TYPE,
        status: ast::VALUE,
        value: 0x1f,
    };
    let wire = cell.to_wire();
    assert_eq!(wire.kind, ak::KEY_TYPE);
    assert_eq!(wire.status, ast::VALUE);
    assert_eq!(wire.value, 0x1f);
    let outcome = AttributeListOutcome {
        cells: [cell; 8],
        inspected: 3,
        flags: alf::PRESENT,
        object_flags: 0,
    };
    let list = outcome.to_wire();
    assert_eq!(list.cells[0].kind, ak::KEY_TYPE);
    assert_eq!(list.cells[7].value, 0x1f);
    assert_eq!(list.inspected, 3);
    assert_eq!(list.flags, alf::PRESENT);
    assert_eq!(list.reserved, 0);

    // (k) Mixed two-slot template: exact eight-read log in phase order.
    let target = fresh_lp64();
    prog_attr(&target, 0x5000, 0, 8, SEL_CLASS, 0x9000, 8);
    target.borrow_mut().set_word(0x9000, 2);
    prog_attr(&target, 0x5000, 1, 8, 0x0102, 0x9100, 8);
    target.borrow_mut().set_word(0x9100, 0xCAFE);
    let (mut read_word, mut read_bytes) = readers(&target);
    let outcome = inspect_request_template(
        0x5000,
        2,
        None,
        LinuxLayout::Lp64,
        &mut read_word,
        &mut read_bytes,
    );
    assert_eq!(outcome.inspected, 2);
    assert_eq!(outcome.flags, alf::PRESENT);
    assert_eq!(outcome.cells[0].status, ast::VALUE);
    assert_eq!(outcome.cells[0].value, 2);
    assert_eq!(
        outcome.cells[1],
        AttrCell {
            kind: 0,
            status: 0,
            value: 0
        }
    );
    assert_no_read_of(&target, 0x5020);
    assert_no_read_of(&target, 0x5028);
    assert_no_read_of(&target, 0x9100);
    // This exact log is the old array reader's. The running code reads the
    // same addresses with one more header read.
    target.borrow_mut().log_len = 0;
    let (read_word, read_bytes) = readers(&target);
    super::inspect_request_template(0x5000, 2, None, LinuxLayout::Lp64, read_word, read_bytes);
    assert_log(
        &target,
        &[
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
            (READ_WORD, 0x5018, 8),
            (READ_WORD, 0x9000, 8),
            (READ_WORD, 0x5000, 8),
            (READ_WORD, 0x5008, 8),
            (READ_WORD, 0x5010, 8),
        ],
    );
}
