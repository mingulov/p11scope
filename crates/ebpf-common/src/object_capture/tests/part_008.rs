
/// E1a boundary equivalence: the packed global form publishes exactly what the
/// direct wrapper publishes, with identical reads, across every kind, layout,
/// and recheck fault combination (plus invalid spans and unreadable values).
#[test]
fn stable_cell_packed_matches_direct() {
    use object_policy::SafeAttributeKind as Kind;
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for (kind, selector, len) in [
            (Kind::Class, SEL_CLASS, w),
            (Kind::KeyType, SEL_KEYTYPE, w),
            (Kind::Token, SEL_TOKEN, 1),
            (Kind::ValueLen, SEL_VALUELEN, w),
            (Kind::ModulusBits, SEL_MODBITS, w),
            (Kind::EcParams, SEL_ECPARAMS, 10),
            // F16 (7.05 PQC): the parameter set rides the same
            // packed-vs-direct comparison as the scalar kinds.
            (Kind::ParameterSet, SEL_PARAMETER_SET, w),
        ] {
            for failed in 0u8..8 {
                for changed in 0u8..8 {
                    for value_case in 0..3 {
                        let run = |packed: bool| {
                            let target = fresh(w);
                            prog_attr(&target, 0x4000, 0, w, selector, 0x8000, len);
                            match (kind, value_case) {
                                (Kind::Token, 0) => {
                                    target.borrow_mut().set_bytes(0x8000, &[1]);
                                }
                                (Kind::Token, 1) => {
                                    target.borrow_mut().set_bytes(0x8000, &[9]);
                                }
                                (Kind::EcParams, 0) => {
                                    target.borrow_mut().set_bytes(0x8000, EC_P256);
                                }
                                (Kind::EcParams, 1) => {
                                    target.borrow_mut().set_bytes(0x8000, &[9; 10]);
                                }
                                (_, 0) => {
                                    let scalar = match kind {
                                        Kind::Class => 3,
                                        Kind::KeyType => 0x10,
                                        Kind::ValueLen => 32,
                                        Kind::ModulusBits => 2048,
                                        // F16 (7.05 PQC): a healthy
                                        // parameter-set code.
                                        Kind::ParameterSet => 2,
                                        _ => unreachable!(),
                                    };
                                    target.borrow_mut().set_word(0x8000, scalar);
                                }
                                (_, 1) => {
                                    target.borrow_mut().set_word(0x8000, 0xFFFF);
                                }
                                // value_case 2 leaves the value unreadable.
                                _ => {}
                            }
                            let mut read_word =
                                crate::FnReader(|addr: u64, _layout: LinuxLayout| {
                                    let original = target.borrow_mut().read_word(addr);
                                    let Some(index) = [0x4000, 0x4000 + w, 0x4000 + 2 * w]
                                        .iter()
                                        .position(|candidate| *candidate == addr)
                                    else {
                                        return original;
                                    };
                                    if failed & (1 << index) != 0 {
                                        Err(())
                                    } else if changed & (1 << index) != 0 {
                                        Ok([SEL_KEYTYPE, 0x9000, len + 1][index])
                                    } else {
                                        original
                                    }
                                });
                            let mut read_bytes = |addr: u64, bytes: &mut [u8]| {
                                target.borrow_mut().read_bytes(addr, bytes)
                            };
                            let mut out = crate::object_wire::ObjectAttributeWire::default();
                            let flags = if packed {
                                let encoded = encode_stable_kind_layout(kind, layout);
                                let (status, value, write_value, contrib) =
                                    unpack_stable_cell(stable_cell_packed(
                                        0x4000,
                                        0,
                                        encoded,
                                        0x8000,
                                        len,
                                        &mut read_word,
                                        &mut read_bytes,
                                    ));
                                out.status = status;
                                if write_value {
                                    out.value = value;
                                }
                                contrib
                            } else {
                                stable_attribute_cell(
                                    0x4000,
                                    0,
                                    kind,
                                    0x8000,
                                    len,
                                    layout,
                                    &mut out,
                                    &mut read_word,
                                    &mut read_bytes,
                                )
                            };
                            let outcome =
                                (out.status, out.value, flags, target.borrow().log().to_vec());
                            outcome
                        };
                        let direct = run(false);
                        let packed = run(true);
                        assert_eq!(
                            packed, direct,
                            "kind={kind:?} failed={failed} changed={changed} value_case={value_case}"
                        );
                    }
                }
            }
            // Invalid header span: the value classifies, then the header
            // addresses refuse; exactly one read (the value) on either path.
            for packed in [false, true] {
                let target = fresh(w);
                match kind {
                    Kind::Token => target.borrow_mut().set_bytes(0x8000, &[1]),
                    Kind::EcParams => target.borrow_mut().set_bytes(0x8000, EC_P256),
                    Kind::Class => target.borrow_mut().set_word(0x8000, 3),
                    Kind::KeyType => target.borrow_mut().set_word(0x8000, 0x10),
                    Kind::ValueLen => target.borrow_mut().set_word(0x8000, 32),
                    Kind::ModulusBits => target.borrow_mut().set_word(0x8000, 2048),
                    // F16 (7.05 PQC): the parameter-set kind classifies
                    // its word like the other scalar kinds.
                    Kind::ParameterSet => target.borrow_mut().set_word(0x8000, 2),
                }
                let (mut rw, mut rb) = readers(&target);
                let mut out = crate::object_wire::ObjectAttributeWire::default();
                let flags = if packed {
                    let encoded = encode_stable_kind_layout(kind, layout);
                    let (status, value, write_value, contrib) = unpack_stable_cell(
                        stable_cell_packed(u64::MAX - 8, 0, encoded, 0x8000, len, &mut rw, &mut rb),
                    );
                    out.status = status;
                    if write_value {
                        out.value = value;
                    }
                    contrib
                } else {
                    stable_attribute_cell(
                        u64::MAX - 8,
                        0,
                        kind,
                        0x8000,
                        len,
                        layout,
                        &mut out,
                        &mut rw,
                        &mut rb,
                    )
                };
                assert_eq!(
                    (out.status, out.value, flags, target.borrow().log().len()),
                    (ast::INVALID_SPAN, 0, 0, 1),
                    "kind={kind:?} packed={packed}"
                );
            }
        }
    }
}

#[test]
fn streamed_alias_header_failures_keep_all_selected_reads() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for (other_ptr, other_len, overlaps) in [
            (0x8000, 16, true),
            (0, 16, false),
            (0x9000, 16, false),
            (u64::MAX, 16, false),
            (0x8000, 0, false),
            (0x7ff8, 9, true),
        ] {
            for failed in 0..4 {
                let target = fresh(w);
                prog_attr(&target, 0x4000, 0, w, SEL_TOKEN, other_ptr, other_len);
                if failed & 1 != 0 {
                    target.borrow_mut().set_fail(0x4000 + w);
                }
                if failed & 2 != 0 {
                    target.borrow_mut().set_fail(0x4000 + 2 * w);
                }
                let (alias, flags) = request_alias_scan(
                    0x4000,
                    1,
                    u64::MAX,
                    0x8000,
                    8,
                    layout,
                    &mut word_reader(&target),
                );
                assert_eq!(alias, failed == 0 && overlaps);
                assert_eq!(
                    flags,
                    if failed == 0 {
                        0
                    } else {
                        alf::HEADER_READ_FAILURE
                    }
                );
                assert_eq!(
                    target.borrow().log(),
                    &[
                        (READ_WORD, 0x4000, w),
                        (READ_WORD, 0x4000 + w, w),
                        (READ_WORD, 0x4000 + 2 * w, w),
                    ]
                );
            }
        }
    }
}

#[test]
fn alias_scan_pack_roundtrips() {
    for alias in [false, true] {
        for flags in [0u8, 1, 0xFF] {
            assert_eq!(
                unpack_alias_scan(pack_alias_scan(alias, flags)),
                (alias, flags)
            );
        }
    }
}

#[test]
fn alias_skip_layout_codec_roundtrips() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        // Every skip the roots produce: per-index skips decode exactly.
        for skip in 0..8u64 {
            assert_eq!(
                decode_alias_skip_layout(encode_alias_skip_layout(skip, layout)),
                (skip, layout)
            );
        }
        // No-skip decodes to a below-`u64::MAX` value that still skips
        // nothing: the scan only compares `j != skip` with `j < 8`.
        let (skip, decoded) = decode_alias_skip_layout(encode_alias_skip_layout(u64::MAX, layout));
        assert_eq!(decoded, layout);
        for j in 0..8u64 {
            assert_ne!(j, skip);
        }
    }
}

/// E1b boundary equivalence: the packed global form returns exactly what the
/// direct wrapper returns, with identical reads, across overlap shapes,
/// header faults, skip values, and one multi-neighbor layout.
#[test]
fn alias_scan_packed_matches_direct() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for (other_ptr, other_len) in [
            (0x8000, 16),
            (0, 16),
            (0x9000, 16),
            (u64::MAX, 16),
            (0x8000, 0),
            (0x7ff8, 9),
        ] {
            for failed in 0..4 {
                for skip in [0u64, 1, u64::MAX] {
                    let run = |packed: bool| {
                        let target = fresh(w);
                        prog_attr(&target, 0x4000, 0, w, SEL_TOKEN, other_ptr, other_len);
                        if failed & 1 != 0 {
                            target.borrow_mut().set_fail(0x4000 + w);
                        }
                        if failed & 2 != 0 {
                            target.borrow_mut().set_fail(0x4000 + 2 * w);
                        }
                        let outcome = if packed {
                            let encoded = encode_alias_skip_layout(skip, layout);
                            unpack_alias_scan(alias_scan_packed(
                                0x4000,
                                1,
                                encoded,
                                0x8000,
                                8,
                                &mut word_reader(&target),
                            ))
                        } else {
                            request_alias_scan(
                                0x4000,
                                1,
                                skip,
                                0x8000,
                                8,
                                layout,
                                &mut word_reader(&target),
                            )
                        };
                        let logged = target.borrow().log().to_vec();
                        (outcome.0, outcome.1, logged)
                    };
                    let direct = run(false);
                    let packed = run(true);
                    assert_eq!(
                        packed, direct,
                        "other=({other_ptr:#x},{other_len}) failed={failed} skip={skip:#x}"
                    );
                }
            }
        }
        // Multi-neighbor: two overlapping selected headers, one skipped.
        for skip in [3u64, u64::MAX] {
            let run = |packed: bool| {
                let target = fresh(w);
                prog_attr(&target, 0x4000, 3, w, SEL_TOKEN, 0x8000, 16);
                prog_attr(&target, 0x4000, 5, w, SEL_KEYTYPE, 0x8000, 16);
                let outcome = if packed {
                    let encoded = encode_alias_skip_layout(skip, layout);
                    unpack_alias_scan(alias_scan_packed(
                        0x4000,
                        8,
                        encoded,
                        0x8000,
                        8,
                        &mut word_reader(&target),
                    ))
                } else {
                    request_alias_scan(
                        0x4000,
                        8,
                        skip,
                        0x8000,
                        8,
                        layout,
                        &mut word_reader(&target),
                    )
                };
                let logged = target.borrow().log().to_vec();
                (outcome.0, outcome.1, logged)
            };
            let direct = run(false);
            let packed = run(true);
            assert!(direct.0, "skip={skip:#x}");
            assert_eq!(packed, direct, "skip={skip:#x}");
        }
    }
}

/// E1c boundary equivalence: the packed global form agrees with the direct
/// core on every address/capacity edge, both layouts, and poison widths.
#[test]
fn alias_capacity_packed_matches_direct() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (ptr, len) in [
            (0u64, 0u64),
            (0x8000, 8),
            (0x7ff8, 9),
            (u64::MAX - 8, 16),
            (u64::MAX, 1),
        ] {
            for (other_ptr, other_cap) in [
                (0u64, 0u64),
                (0, 16),
                (0x8000, 0),
                (0x8000, 16),
                (0x9000, 16),
                (0x7ff8, 9),
                (u64::MAX, 16),
                (u64::MAX - 8, 16),
            ] {
                let direct = alias_capacity_core(ptr, len, other_ptr, other_cap, layout);
                let wb = layout.word_bytes() as u64;
                assert_eq!(
                    alias_capacity_packed(ptr, len, other_ptr, other_cap, wb),
                    u64::from(direct),
                    "ptr={ptr:#x} len={len} other=({other_ptr:#x},{other_cap})"
                );
                // Spot-anchor the verdict (not just equivalence): disjoint and
                // zero spans never alias; identical spans always do.
                if ptr == 0x8000 && len == 8 {
                    let expected = (other_ptr, other_cap) == (0x8000, 16)
                        || (other_ptr, other_cap) == (0x7ff8, 9);
                    assert_eq!(direct, expected, "other=({other_ptr:#x},{other_cap})");
                }
            }
        }
        // Poison widths publish "no alias" without a layout.
        for wb in [0u64, 3, 5, 7, 9, u64::MAX] {
            assert_eq!(decode_alias_capacity_layout(wb), None);
            assert_eq!(
                alias_capacity_packed(0x8000, 8, 0x8000, 16, wb),
                0,
                "wb={wb}"
            );
        }
    }
}

#[test]
fn slot_kind_codes_stay_consecutive_from_class() {
    // `slot_kind_selected` subtracts CLASS and range-checks; any renumber
    // must update it together with this pin.
    assert_eq!(
        [
            attr_kind::CLASS,
            attr_kind::KEY_TYPE,
            attr_kind::TOKEN,
            attr_kind::VALUE_LEN,
            attr_kind::MODULUS_BITS,
            attr_kind::EC_PARAMS,
            // F16 (7.05 PQC) reviewed row: kind 7 stays consecutive.
            attr_kind::PARAMETER_SET,
        ],
        [1, 2, 3, 4, 5, 6, 7]
    );
    for code in 0u8..=u8::MAX {
        assert_eq!(
            slot_kind_selected(code),
            kind_from_code(code).is_some(),
            "code {code}"
        );
    }
}

#[test]
fn selector_for_kind_inverts_policy_mapping() {
    use object_policy::SafeAttributeKind;
    for kind in [
        SafeAttributeKind::Class,
        SafeAttributeKind::KeyType,
        SafeAttributeKind::Token,
        SafeAttributeKind::ValueLen,
        SafeAttributeKind::ModulusBits,
        SafeAttributeKind::EcParams,
        // F16 (7.05 PQC) reviewed row: the parameter-set selector.
        SafeAttributeKind::ParameterSet,
    ] {
        assert_eq!(
            object_policy::safe_attribute_kind(selector_for_kind(kind)),
            Some(kind),
            "{kind:?}"
        );
    }
}

// F16 (7.05 PQC) RED: the parameter-set wire kind (raw code 7)
// selects and decodes. Compiles before GREEN, fails on both
// assertions; the kind tables gain their reviewed row with GREEN.
#[test]
fn pqc_parameter_set_wire_kind_selected() {
    assert!(slot_kind_selected(7), "kind 7 selects");
    assert!(kind_from_code(7).is_some(), "kind 7 decodes");
}

// F16 (7.05 PQC) RED: request-template secrets twins. A healthy
// parameter-set word reads exactly its word and classifies; secret
// bytes behind a parameter-set value pointer refuse; the seed and
// value selectors stay silent (their value words are never read,
// and no value-byte read happens anywhere). The parameter-set cell
// assertions fail before GREEN (unknown selector, all-zero cell);
// the seed/value silence assertions guard the boundary on both sides.
#[test]
fn pqc_parameter_set_request_slot_reads_exact_word() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        const BASE: u64 = 0x5000;
        const VAL: u64 = 0x9000;
        // Slot 0: a healthy parameter-set word (ML-DSA-65 code).
        prog_attr(&target, BASE, 0, w, SEL_PARAMETER_SET, VAL, w);
        target.borrow_mut().set_word(VAL, 2);
        // Slot 1: secret bytes behind the value pointer refuse.
        prog_attr(&target, BASE, 1, w, SEL_PARAMETER_SET, VAL + 0x100, w);
        target
            .borrow_mut()
            .set_word(VAL + 0x100, 0x5EED_5EED_5EED_5EED);
        // Slots 2-3: seed/value selectors stay silent even when their
        // words would classify under the approved selector.
        prog_attr(&target, BASE, 2, w, SEL_SEED, VAL + 0x200, w);
        prog_attr(&target, BASE, 3, w, SEL_VALUE, VAL + 0x300, w);
        target.borrow_mut().set_word(VAL + 0x200, 2);
        target.borrow_mut().set_word(VAL + 0x300, 2);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome =
            inspect_request_template(BASE, 4, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.inspected, 4, "{layout:?}");
        assert_eq!(
            (
                outcome.cells[0].kind,
                outcome.cells[0].status,
                outcome.cells[0].value
            ),
            (7, ast::VALUE, 2),
            "healthy set classifies {layout:?}"
        );
        assert_eq!(
            (
                outcome.cells[1].kind,
                outcome.cells[1].status,
                outcome.cells[1].value
            ),
            (7, ast::UNSUPPORTED, 0),
            "secret bytes refuse {layout:?}"
        );
        for slot in [2usize, 3] {
            assert_eq!(
                outcome.cells[slot],
                AttrCell {
                    kind: 0,
                    status: 0,
                    value: 0
                },
                "secret selector silent at slot {slot} {layout:?}"
            );
        }
        assert_no_read_of(&target, VAL + 0x200);
        assert_no_read_of(&target, VAL + 0x300);
        assert_no_bytes_reads(&target);
    }
}

// F16 (7.05 PQC) RED: Get entry retains the parameter-set header and
// the return establishes it, beside a silent seed neighbor. The
// slot-count and establishment assertions fail before GREEN (the
// selector retains nothing); the seed silence guards the boundary.
#[test]
fn pqc_parameter_set_get_roundtrip_establishes() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        prog_attr(&target, 0x4000, 0, w, SEL_PARAMETER_SET, 0x8000, w);
        target.borrow_mut().set_word(0x8000, 2);
        prog_attr(&target, 0x4000, 1, w, SEL_SEED, 0x8100, w);
        target.borrow_mut().set_word(0x8100, 2);
        let mut state = GetEntryState::default();
        let verdict = capture_get_entry(0x4000, 2, layout, &mut state, word_reader(&target));
        assert_eq!(verdict.inspected, 2, "{layout:?}");
        assert_eq!(verdict.slot_count, 1, "{layout:?}: the set header retains");
        let (r, b) = readers(&target);
        let outcome = capture_get_return(&state, CKR_OK, ReturnAuthority::AUTHORIZED, layout, r, b);
        assert_eq!(
            (
                outcome.cells[0].kind,
                outcome.cells[0].status,
                outcome.cells[0].value
            ),
            (7, ast::VALUE, 2),
            "the set establishes {layout:?}"
        );
        assert_eq!(
            outcome.cells[1],
            AttrCell {
                kind: 0,
                status: 0,
                value: 0
            },
            "the seed neighbor stays silent {layout:?}"
        );
        assert_no_read_of(&target, 0x8100);
        assert_no_bytes_reads(&target);
    }
}

// F16 residual (review item 7): kind-7 privacy canary on the
// request path. A hostile parameter-set slot whose value pointer
// aims into the CKA_SEED canary buffer classifies to nothing: the
// emitted cell is (7, UNSUPPORTED, 0), the seed slot stays silent,
// and no emitted cell carries a canary-derived value on either
// layout. The healthy slot proves the template processed.
#[test]
fn pqc_parameter_set_seed_canary_alias_request_refuses() {
    const CANARY: u64 = 0x5EED_5EED_5EED_5EED;
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        const BASE: u64 = 0x5000;
        const SEED_BUF: u64 = 0x9000;
        // The CKA_SEED canary buffer: seed bytes the capture must
        // never retain or emit.
        target.borrow_mut().set_bytes(SEED_BUF, &[0x5E; 32]);
        target.borrow_mut().set_word(SEED_BUF, CANARY);
        // Slot 0: the hostile alias — a parameter-set value pointer
        // into the canary buffer.
        prog_attr(&target, BASE, 0, w, SEL_PARAMETER_SET, SEED_BUF, w);
        // Slot 1: the seed selector itself stays silent.
        prog_attr(&target, BASE, 1, w, SEL_SEED, SEED_BUF + 0x10, w);
        // Slot 2: a healthy set word proves the template processed.
        prog_attr(&target, BASE, 2, w, SEL_PARAMETER_SET, 0xA000, w);
        target.borrow_mut().set_word(0xA000, 2);
        let (mut read_word, mut read_bytes) = readers(&target);
        let outcome =
            inspect_request_template(BASE, 3, None, layout, &mut read_word, &mut read_bytes);
        assert_eq!(outcome.inspected, 3, "{layout:?}");
        assert_eq!(
            (
                outcome.cells[0].kind,
                outcome.cells[0].status,
                outcome.cells[0].value
            ),
            (7, ast::UNSUPPORTED, 0),
            "the canary alias refuses {layout:?}"
        );
        assert_eq!(
            outcome.cells[1],
            AttrCell {
                kind: 0,
                status: 0,
                value: 0
            },
            "the seed selector stays silent {layout:?}"
        );
        assert_eq!(
            (
                outcome.cells[2].kind,
                outcome.cells[2].status,
                outcome.cells[2].value
            ),
            (7, ast::VALUE, 2),
            "the healthy word classifies {layout:?}"
        );
        // The ring payload is these cells: no canary-derived value
        // may appear in any of them.
        for (index, cell) in outcome.cells.iter().enumerate() {
            assert!(
                cell.value == 0 || cell.value == 2,
                "cell {index} carries no canary byte {layout:?}: {cell:?}"
            );
        }
        assert_no_read_of(&target, SEED_BUF + 0x10);
        assert_no_bytes_reads(&target);
    }
}

// F16 residual (review item 7): the same canary on the Get
// entry/return path. The aliased set header retains, the return
// refuses it to (7, UNSUPPORTED, 0), the seed neighbor stays
// silent, and no emitted cell carries a canary-derived value.
#[test]
fn pqc_parameter_set_seed_canary_alias_get_refuses() {
    const CANARY: u64 = 0x5EED_5EED_5EED_5EED;
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        const SEED_BUF: u64 = 0x8000;
        target.borrow_mut().set_bytes(SEED_BUF, &[0x5E; 32]);
        target.borrow_mut().set_word(SEED_BUF, CANARY);
        prog_attr(&target, 0x4000, 0, w, SEL_PARAMETER_SET, SEED_BUF, w);
        prog_attr(&target, 0x4000, 1, w, SEL_SEED, SEED_BUF + 0x10, w);
        prog_attr(&target, 0x4000, 2, w, SEL_PARAMETER_SET, 0xA000, w);
        target.borrow_mut().set_word(0xA000, 2);
        let mut state = GetEntryState::default();
        let verdict = capture_get_entry(0x4000, 3, layout, &mut state, word_reader(&target));
        assert_eq!(verdict.inspected, 3, "{layout:?}");
        assert_eq!(verdict.slot_count, 2, "{layout:?}: both set headers retain");
        let (r, b) = readers(&target);
        let outcome = capture_get_return(&state, CKR_OK, ReturnAuthority::AUTHORIZED, layout, r, b);
        assert_eq!(
            (
                outcome.cells[0].kind,
                outcome.cells[0].status,
                outcome.cells[0].value
            ),
            (7, ast::UNSUPPORTED, 0),
            "the canary alias refuses {layout:?}"
        );
        assert_eq!(
            outcome.cells[1],
            AttrCell {
                kind: 0,
                status: 0,
                value: 0
            },
            "the seed neighbor stays silent {layout:?}"
        );
        assert_eq!(
            (
                outcome.cells[2].kind,
                outcome.cells[2].status,
                outcome.cells[2].value
            ),
            (7, ast::VALUE, 2),
            "the healthy word establishes {layout:?}"
        );
        for (index, cell) in outcome.cells.iter().enumerate() {
            assert!(
                cell.value == 0 || cell.value == 2,
                "cell {index} carries no canary byte {layout:?}: {cell:?}"
            );
        }
        assert_no_read_of(&target, SEED_BUF + 0x10);
        assert_no_bytes_reads(&target);
    }
}
