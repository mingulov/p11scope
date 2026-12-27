
// H7-E1: unjoined continuity denies every return read directly in the
// shared core (no adapter mirror): result handles, Find and Get each
// read zero words under `ReturnAuthority::for_return` with straddled,
// absent or flagged stamps, while joined stamps authorize. This pins the
// guarantee the return adapter's gate relies on.
#[test]
fn object_producer_continuity_denied_authority_reads_nothing() {
    use crate::InstanceStamp;
    let clean = InstanceStamp {
        epoch: 7,
        global: 9,
        fault: 11,
        file_slot_plus1: 3,
        flags: crate::instance::STAMP_VALID,
    };
    let zero = InstanceStamp::default();
    let mut moved = clean;
    moved.epoch = moved.epoch.wrapping_add(1);
    let mut flagged = clean;
    flagged.flags |= crate::instance::STAMP_LOCAL_FAULT;
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        // Joined control: the same vectors read.
        let target = fresh(w);
        target.borrow_mut().set_word(0x10000, 0x42);
        let (verdict, words) = capture_return_handles(
            [true, false],
            [true, false],
            [0x10000, 0],
            CKR_OK,
            ReturnAuthority::for_return(true, true, clean, clean),
            layout,
            word_reader(&target),
        );
        assert_eq!(verdict.statuses[0], hst::VALUE);
        assert_eq!(words[0], 0x42);
        assert_eq!(target.borrow().log().len(), 1);
        for (name, entry, ret) in [
            ("absent", zero, clean),
            ("straddled", clean, moved),
            ("flagged", flagged, flagged),
        ] {
            let authority = ReturnAuthority::for_return(true, true, entry, ret);
            assert!(!authority.is_authorized(), "{name} denies");
            let target = fresh(w);
            target.borrow_mut().set_word(0x10000, 0x42);
            let (verdict, words) = capture_return_handles(
                [true, false],
                [true, false],
                [0x10000, 0],
                CKR_OK,
                authority,
                layout,
                word_reader(&target),
            );
            assert_eq!(verdict.statuses[0], hst::PROTOCOL_UNAVAILABLE, "{name}");
            assert_eq!(words, [0, 0]);
            assert_log(&target, &[]);
            let target = fresh(w);
            target.borrow_mut().set_word(0x21000, 2);
            target.borrow_mut().set_word(0x20000, 0x51);
            let (verdict, _) = capture_find_return(
                0x20000,
                8,
                0x21000,
                CKR_OK,
                authority,
                layout,
                word_reader(&target),
            );
            assert!(!verdict.valid, "{name}");
            assert_log(&target, &[]);
            let target = fresh(w);
            let mut state = crate::object_wire::ObjectStart {
                get_template_base: 0x40000,
                inspected_header_end: 0x40000 + 3 * w,
                get_inspected: 1,
                ..Default::default()
            };
            state.slots[0] = ObjectAttributeSlot {
                value_ptr: 0x50000,
                entry_capacity: w,
                kind: ak::CLASS,
                ..Default::default()
            };
            prog_attr(&target, 0x40000, 0, w, SEL_CLASS, 0x50000, w);
            target.borrow_mut().set_word(0x50000, 3);
            let (mut read_word, mut read_bytes) = readers(&target);
            let outcome = capture_get_return(
                &state,
                CKR_OK,
                authority,
                layout,
                &mut read_word,
                &mut read_bytes,
            );
            assert_eq!(outcome.inspected, 0, "{name}");
            assert_log(&target, &[]);
        }
    }
}

// E4 executes the actual in-place production seams. Expected lists are
// literals or come from the model, never from a second implementation.
fn streamed_program_six(target: &RefCell<FakeTarget>, layout: LinuxLayout) {
    let w = layout.word_bytes() as u64;
    for (i, (selector, len, value)) in [
        (SEL_CLASS, w, 4),
        (SEL_KEYTYPE, w, 0x1f),
        (SEL_TOKEN, 1, 1),
        (SEL_VALUELEN, w, 32),
        (SEL_MODBITS, w, 4096),
        (SEL_ECPARAMS, 10, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let ptr = 0x8000 + i as u64 * 32;
        prog_attr(target, 0x4000, i as u64, w, selector, ptr, len);
        if selector == SEL_TOKEN {
            target.borrow_mut().set_bytes(ptr, &[1]);
        } else if selector == SEL_ECPARAMS {
            target.borrow_mut().set_bytes(ptr, EC_P256);
        } else {
            target.borrow_mut().set_word(ptr, value);
        }
    }
    // Unknown/private selectors must never authorize pointer/length reads.
    target.borrow_mut().set_word(0x4000 + 6 * 3 * w, 0x0011);
    target.borrow_mut().set_word(0x4000 + 7 * 3 * w, 0x0102);
}

fn streamed_assert_list(
    out: &crate::object_wire::ObjectAttributeListWire,
    expected: AttributeListOutcome,
) {
    assert_eq!(out.inspected, expected.inspected);
    assert_eq!(out.flags, expected.flags);
    assert_eq!(out.reserved, 0);
    for i in 0..8 {
        assert_eq!(
            (out.cells[i].kind, out.cells[i].status, out.cells[i].value),
            (
                expected.cells[i].kind,
                expected.cells[i].status,
                expected.cells[i].value
            ),
            "slot {i}"
        );
    }
}

#[test]
fn streamed_request_six_fields_match_the_model_and_privacy() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let target = fresh(layout.word_bytes() as u64);
        streamed_program_six(&target, layout);
        let expected = expected_list(&SIX_VALUES, 8, alf::PRESENT, 0);
        let mut out = crate::object_wire::ObjectAttributeListWire::default();
        let (r, b) = readers(&target);
        let flags = crate::object_flow::production_inspect_request_template(
            0x4000, 8, None, layout, &mut out, r, b,
        );
        streamed_assert_list(&out, expected);
        assert_eq!(flags, expected.object_flags);
        assert_eq!(
            out.cells[..6]
                .iter()
                .filter(|c| c.status == ast::VALUE)
                .count(),
            6
        );
        for i in 0..6 {
            assert_eq!(
                target
                    .borrow()
                    .log()
                    .iter()
                    .filter(|entry| entry.1 == 0x8000 + i * 32)
                    .count(),
                1,
                "one authorized value read per slot"
            );
        }
        let w = layout.word_bytes() as u64;
        for i in 6..8 {
            assert_no_read_of(&target, 0x4000 + i * 3 * w + w);
            assert_no_read_of(&target, 0x4000 + i * 3 * w + 2 * w);
        }
    }
}

#[test]
fn streamed_request_alias_inexact_neighbor_and_peer_never_read_values() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for peer in [false, true] {
            let target = fresh(w);
            prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
            prog_attr(
                &target,
                if peer { 0x6000 } else { 0x4000 },
                if peer { 0 } else { 1 },
                w,
                SEL_TOKEN,
                0x8000,
                2,
            );
            let mut out = crate::object_wire::ObjectAttributeListWire::default();
            let (r, b) = readers(&target);
            let flags = crate::object_flow::production_inspect_request_template(
                0x4000,
                if peer { 1 } else { 2 },
                if peer { Some((0x6000, 1)) } else { None },
                layout,
                &mut out,
                r,
                b,
            );
            assert_eq!(out.cells[0].status, ast::ALIAS);
            assert_ne!(flags & ofl::ALIAS, 0);
            assert_no_read_of(&target, 0x8000);
            assert_no_bytes_reads(&target);
        }
    }
}

// Mutation caught: any peer slot read through another slot's index.
#[test]
fn streamed_request_alias_in_the_last_peer_slot_is_found() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
        for i in 0..7 {
            prog_attr(&target, 0x6000, i, w, SEL_CLASS, 0x9000 + i * 8, w);
        }
        prog_attr(&target, 0x6000, 7, w, SEL_CLASS, 0x8000, w);
        target.borrow_mut().set_word(0x8000, 3);
        let mut out = crate::object_wire::ObjectAttributeListWire::default();
        let (r, b) = readers(&target);
        let flags = crate::object_flow::production_inspect_request_template(
            0x4000,
            1,
            Some((0x6000, 8)),
            layout,
            &mut out,
            r,
            b,
        );
        assert_eq!(out.cells[0].status, ast::ALIAS, "{layout:?}");
        assert_ne!(flags & ofl::ALIAS, 0);
        assert_no_read_of(&target, 0x8000);
    }
}

#[test]
fn streamed_request_header_recheck_discards_classified_value() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
        target.borrow_mut().set_word(0x8000, 3);
        let seen = core::cell::Cell::new(false);
        let mut out = crate::object_wire::ObjectAttributeListWire::default();
        let flags = crate::object_flow::production_inspect_request_template(
            0x4000,
            1,
            None,
            layout,
            &mut out,
            crate::FnReader(|addr, _layout| {
                if addr == 0x8000 {
                    seen.set(true);
                }
                if addr == 0x4000 && seen.get() {
                    Ok(SEL_KEYTYPE)
                } else {
                    target.borrow_mut().read_word(addr)
                }
            }),
            |addr, buf| target.borrow_mut().read_bytes(addr, buf),
        );
        assert!(seen.get());
        assert_eq!(out.cells[0].status, ast::CHANGED);
        assert_eq!(out.cells[0].value, 0);
        assert_ne!(flags & ofl::CHANGED_METADATA, 0);
    }
}

#[test]
fn streamed_get_entry_retains_selected_headers_and_failure_flags() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        streamed_program_six(&target, layout);
        target.borrow_mut().set_fail(0x4000 + w);
        // The read of slot 0's pointer fails, so five of the six are kept.
        let expected = GetEntryVerdict {
            inspected: 8,
            slot_count: 5,
            entry_flags: alf::TRUNCATED | alf::HEADER_READ_FAILURE,
        };
        let mut side = crate::object_wire::ObjectStart {
            flags: ofl::PARTIAL_RESULT as u16,
            ..Default::default()
        };
        let actual = crate::object_flow::production_capture_get_entry(
            0x4000,
            9,
            layout,
            &mut side,
            word_reader(&target),
        );
        assert_eq!(actual, expected);
        assert_eq!(side.get_inspected, 8);
        assert_eq!(side.get_template_base, 0x4000);
        assert_eq!(side.inspected_header_end, 0x4000 + 8 * 3 * w);
        assert_eq!(side.flags & 0xff, ofl::PARTIAL_RESULT as u16);
        assert_eq!((side.flags >> 8) & 15, u16::from(expected.entry_flags));
        let kept = [
            (ak::KEY_TYPE, 1, w),
            (ak::TOKEN, 2, 1),
            (ak::VALUE_LEN, 3, w),
            (ak::MODULUS_BITS, 4, w),
            (ak::EC_PARAMS, 5, 10),
        ];
        assert_eq!(retained_slots(&side), 5);
        for (i, (kind, index, capacity)) in kept.into_iter().enumerate() {
            let a = &side.slots[i];
            assert_eq!(
                (a.kind, a.slot_index, a.value_ptr, a.entry_capacity),
                (kind, index, 0x8000 + u64::from(index) * 32, capacity)
            );
            assert_eq!(a.returned_len, 0);
            assert_eq!(a.status, 0);
            assert_eq!(a.reserved, [0; 5]);
        }
        for i in 6..8 {
            assert_no_read_of(&target, 0x4000 + i * 3 * w + w);
            assert_no_read_of(&target, 0x4000 + i * 3 * w + 2 * w);
        }
        for i in 0..6 {
            assert_no_read_of(&target, 0x8000 + i * 32);
        }
    }
}

#[test]
fn streamed_get_return_six_fields_and_authority_twins() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let target = fresh(layout.word_bytes() as u64);
        streamed_program_six(&target, layout);
        let mut side = crate::object_wire::ObjectStart::default();
        crate::object_flow::production_capture_get_entry(
            0x4000,
            8,
            layout,
            &mut side,
            word_reader(&target),
        );
        let expected = expected_list(&SIX_VALUES, 8, alf::PRESENT, 0);
        let mut out = crate::object_wire::ObjectAttributeListWire::default();
        let (r, b) = readers(&target);
        let flags = crate::object_flow::production_capture_get_return(
            &side,
            CKR_OK,
            ReturnAuthority::AUTHORIZED,
            layout,
            &mut out,
            r,
            b,
        );
        streamed_assert_list(&out, expected);
        assert_eq!(flags, expected.object_flags);
        for (rv, authority) in [
            (CKR_PENDING, ReturnAuthority::AUTHORIZED),
            (6, ReturnAuthority::AUTHORIZED),
            (
                CKR_OK,
                ReturnAuthority {
                    owner_live: false,
                    phase_ready: true,
                    continuity_joined: true,
                },
            ),
            (
                CKR_OK,
                ReturnAuthority {
                    owner_live: true,
                    phase_ready: false,
                    continuity_joined: true,
                },
            ),
            (
                CKR_OK,
                ReturnAuthority {
                    owner_live: true,
                    phase_ready: true,
                    continuity_joined: false,
                },
            ),
        ] {
            target.borrow_mut().log_len = 0;
            let mut out = crate::object_wire::ObjectAttributeListWire::default();
            let (r, b) = readers(&target);
            crate::object_flow::production_capture_get_return(
                &side, rv, authority, layout, &mut out, r, b,
            );
            assert_eq!(target.borrow().log_len, 0);
            assert!(out == crate::object_wire::ObjectAttributeListWire::default());
        }
    }
}

#[test]
fn streamed_get_return_entry_capacity_alias_and_race_controls() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for mode in 0..5 {
            let target = fresh(w);
            prog_attr(
                &target,
                0x4000,
                0,
                w,
                SEL_CLASS,
                0x8000,
                if mode == 0 { w - 1 } else { w },
            );
            if mode == 1 {
                prog_attr(&target, 0x4000, 1, w, SEL_TOKEN, 0x8000, 2);
            }
            target.borrow_mut().set_word(0x8000, 3);
            let mut side = crate::object_wire::ObjectStart::default();
            crate::object_flow::production_capture_get_entry(
                0x4000,
                if mode == 1 { 2 } else { 1 },
                layout,
                &mut side,
                word_reader(&target),
            );
            if mode == 0 {
                target.borrow_mut().set_word(0x4000 + 2 * w, w);
            }
            if mode == 2 {
                target
                    .borrow_mut()
                    .set_word(0x4000 + 2 * w, unavailable_len(layout));
            }
            if mode == 3 {
                target.borrow_mut().set_word(0x4000 + w, 0x9000);
            }
            target.borrow_mut().log_len = 0;
            let seen = core::cell::Cell::new(false);
            let mut out = crate::object_wire::ObjectAttributeListWire::default();
            crate::object_flow::production_capture_get_return(
                &side,
                CKR_ATTRIBUTE_SENSITIVE,
                ReturnAuthority::AUTHORIZED,
                layout,
                &mut out,
                crate::FnReader(|addr, _layout| {
                    if addr == 0x8000 {
                        seen.set(true);
                    }
                    if mode == 4 && addr == 0x4000 && seen.get() {
                        Ok(SEL_KEYTYPE)
                    } else {
                        target.borrow_mut().read_word(addr)
                    }
                }),
                |addr, buf| target.borrow_mut().read_bytes(addr, buf),
            );
            assert_eq!(
                out.cells[0].status,
                [
                    ast::INSUFFICIENT_CAPACITY,
                    ast::ALIAS,
                    ast::UNAVAILABLE,
                    ast::CHANGED,
                    ast::CHANGED
                ][mode]
            );
            assert_eq!(out.cells[0].value, 0);
            if mode < 4 {
                assert_no_read_of(&target, 0x8000);
            } else {
                assert!(seen.get());
            }
        }
    }
}

#[test]
fn streamed_request_policy_and_span_corpus_matches_the_model() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for selector in [
            SEL_CLASS,
            SEL_KEYTYPE,
            SEL_TOKEN,
            SEL_VALUELEN,
            SEL_MODBITS,
            SEL_ECPARAMS,
            0x11,
        ] {
            for mode in 0..11 {
                let target = fresh(w);
                let len = if selector == SEL_TOKEN {
                    1
                } else if selector == SEL_ECPARAMS {
                    10
                } else {
                    w
                };
                let ptr = if mode == 1 {
                    0
                } else if mode == 2 {
                    u64::MAX - 1
                } else {
                    0x8000
                };
                prog_attr(
                    &target,
                    0x4000,
                    0,
                    w,
                    selector,
                    ptr,
                    if mode == 3 { len + 1 } else { len },
                );
                let value = match selector {
                    SEL_KEYTYPE => 0x1f,
                    SEL_TOKEN => 1,
                    SEL_VALUELEN => 32,
                    SEL_MODBITS => 4096,
                    _ => 3,
                };
                target
                    .borrow_mut()
                    .set_word(0x8000, if mode == 4 { u64::MAX } else { value });
                target.borrow_mut().set_bytes(
                    0x8000,
                    if selector == SEL_ECPARAMS {
                        EC_P256
                    } else {
                        &[1]
                    },
                );
                if mode == 5 {
                    target.borrow_mut().set_fail(0x4000);
                }
                if mode == 6 {
                    target.borrow_mut().set_fail(0x4000 + w);
                }
                if mode == 7 {
                    target.borrow_mut().set_fail(0x4000 + 2 * w);
                }
                if mode == 8 {
                    target.borrow_mut().set_fail(ptr);
                }
                if mode == 9 {
                    target.borrow_mut().set_bytes(0x8000, &[0xff; 10]);
                }
                if mode == 10 {
                    prog_attr(&target, 0x4000, 1, w, SEL_TOKEN, 0x8000, 2);
                }
                let count = if mode == 10 { 2 } else { 1 };
                let expected = expected_request(selector, mode, layout);
                let mut out = crate::object_wire::ObjectAttributeListWire::default();
                let (r, b) = readers(&target);
                let flags = crate::object_flow::production_inspect_request_template(
                    0x4000, count, None, layout, &mut out, r, b,
                );
                streamed_assert_list(&out, expected);
                assert_eq!(flags, expected.object_flags);
                if selector == 0x11 {
                    assert_no_read_of(&target, 0x4000 + w);
                    assert_no_read_of(&target, 0x4000 + 2 * w);
                }
                if [ast::UNAVAILABLE, ast::INVALID_LENGTH, ast::INVALID_SPAN]
                    .contains(&out.cells[0].status)
                {
                    assert_no_read_of(&target, ptr);
                }
            }
        }
    }
}

#[test]
fn streamed_empty_and_overflow_templates_read_nothing_including_peer() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (base, count) in [(0, 0), (0x4000, u64::MAX), (u64::MAX - 23, 1), (0, 1)] {
            let target = fresh(layout.word_bytes() as u64);
            let mut out = crate::object_wire::ObjectAttributeListWire::default();
            let (r, b) = readers(&target);
            crate::object_flow::production_inspect_request_template(
                base,
                count,
                Some((0x8000, 8)),
                layout,
                &mut out,
                r,
                b,
            );
            assert_eq!(target.borrow().log_len, 0);
            assert_eq!(out.inspected, 0);
            assert_eq!(out.flags, if count == 0 { 0 } else { alf::INVALID_SPAN });
        }
    }
}

#[test]
fn streamed_get_private_flags_never_enter_public_tail() {
    use crate::object_wire::{
        canonical_object_wire, ObjectCallWire, ObjectStart, GET_ENTRY_FLAGS_MASK,
    };
    let function = fid("C_GetAttributeValue");
    let row = canonical_object_wire(function);
    let side = ObjectStart {
        phase: 3,
        descriptor_index: function + 1,
        flags: GET_ENTRY_FLAGS_MASK | ofl::PARTIAL_RESULT as u16,
        ..Default::default()
    };
    let mut tail = ObjectCallWire::default();
    assert!(unsafe {
        crate::object_flow::adapter_tail_fill(&mut tail, Some(&side), function + 1, Some(&row))
    });
    assert_eq!(tail.flags, ofl::PARTIAL_RESULT);
}

#[test]
fn streamed_get_partial_result_corpus_matches_the_model() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for rv in [
            CKR_OK,
            CKR_ATTRIBUTE_SENSITIVE,
            CKR_ATTRIBUTE_TYPE_INVALID,
            CKR_BUFFER_TOO_SMALL,
        ] {
            for mode in 0..13 {
                let target = fresh(w);
                streamed_program_six(&target, layout);
                if mode == 1 {
                    target.borrow_mut().set_word(0x4000 + w, 0);
                }
                if mode == 2 {
                    target.borrow_mut().set_word(0x4000 + 2 * w, w - 1);
                }
                if mode == 9 {
                    target.borrow_mut().set_word(0x4000 + w, u64::MAX - 1);
                }
                if mode == 10 {
                    prog_attr(&target, 0x4000, 1, w, SEL_TOKEN, 0x8000, 2);
                }
                if mode == 12 {
                    target.borrow_mut().set_word(0x4000, 0x11);
                }
                let mut side = crate::object_wire::ObjectStart::default();
                crate::object_flow::production_capture_get_entry(
                    0x4000,
                    9,
                    layout,
                    &mut side,
                    word_reader(&target),
                );
                match mode {
                    1 | 4 => target.borrow_mut().set_word(0x4000 + w, 0x9000),
                    2 => target.borrow_mut().set_word(0x4000 + 2 * w, w),
                    3 => target
                        .borrow_mut()
                        .set_word(0x4000 + 2 * w, unavailable_len(layout)),
                    5 => target.borrow_mut().set_word(0x4000, SEL_KEYTYPE),
                    6 => target.borrow_mut().set_word(0x4000 + 2 * w, w + 1),
                    7 => target.borrow_mut().set_fail(0x8000),
                    8 => target.borrow_mut().set_fail(0x4000),
                    11 => target.borrow_mut().set_word(0x8000, u64::MAX),
                    _ => {}
                }
                let expected = expected_get(mode);
                let mut out = crate::object_wire::ObjectAttributeListWire::default();
                let (r, b) = readers(&target);
                let flags = crate::object_flow::production_capture_get_return(
                    &side,
                    rv,
                    ReturnAuthority::AUTHORIZED,
                    layout,
                    &mut out,
                    r,
                    b,
                );
                streamed_assert_list(&out, expected);
                assert_eq!(flags, expected.object_flags);
                if [
                    ast::SIZE_ONLY,
                    ast::UNAVAILABLE,
                    ast::INVALID_LENGTH,
                    ast::CHANGED,
                    ast::ALIAS,
                    ast::INVALID_SPAN,
                    ast::INSUFFICIENT_CAPACITY,
                ]
                .contains(&out.cells[0].status)
                {
                    assert_no_read_of(&target, 0x8000);
                }
                if mode == 12 {
                    assert_no_read_of(&target, 0x4000 + w);
                    assert_no_read_of(&target, 0x4000 + 2 * w);
                }
            }
        }
    }
}

#[test]
fn streamed_actual_pair_body_checks_peer_before_either_value_read() {
    use crate::object_wire::{canonical_object_wire, ObjectStart};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for mode in 0..4 {
            let target = fresh(w);
            // Mode0 checks shared values; mode1 aliases pair1's value with
            // pair0's header; mode2 makes
            // pair1's length inexact; mode3 aliases pair0's value with pair1's
            // inspected header (use Token for a distinguishable byte read).
            prog_attr(
                &target,
                0x4000,
                0,
                w,
                if mode == 3 { SEL_TOKEN } else { SEL_CLASS },
                if mode == 3 { 0x6000 } else { 0x8000 },
                if mode == 3 { 1 } else { w },
            );
            prog_attr(
                &target,
                0x6000,
                0,
                w,
                if mode == 1 { SEL_TOKEN } else { SEL_CLASS },
                if mode == 1 { 0x4000 } else { 0x8000 },
                if mode == 1 {
                    1
                } else if mode == 2 {
                    w + 1
                } else {
                    w
                },
            );
            target.borrow_mut().set_word(0x8000, 3);
            target.borrow_mut().set_bytes(0x6000, &[1]);
            let row = canonical_object_wire(fid("C_GenerateKeyPair"));
            let mut side = ObjectStart::default();
            let mut fetches = std::vec::Vec::new();
            let mut fetch = |arg| {
                fetches.push(arg);
                Some(if arg == row.template_args[0] {
                    0x4000
                } else if arg == row.template_args[2] {
                    0x6000
                } else {
                    1
                })
            };
            let (r, b) = readers(&target);
            crate::object_flow::capture_request_pairs(&mut side, &row, layout, &mut fetch, r, b);
            assert_eq!(fetches, row.template_args);
            assert_eq!(
                side.requested[0].cells[0].status,
                if mode == 1 { ast::VALUE } else { ast::ALIAS }
            );
            if mode < 2 {
                assert_eq!(side.requested[1].cells[0].status, ast::ALIAS);
            }
            if mode == 2 {
                assert_eq!(side.requested[1].cells[0].status, ast::INVALID_LENGTH);
            }
            if mode < 3 && mode != 1 {
                assert_no_read_of(&target, 0x8000);
            } else {
                assert_no_bytes_reads(&target);
            }
        }
    }
}

#[test]
fn streamed_actual_pair_body_distinguishes_failed_argument_from_empty() {
    use crate::object_wire::{canonical_object_wire, ObjectStart};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let row = canonical_object_wire(fid("C_GenerateKeyPair"));
        for failed in row.template_args {
            let target = fresh(w);
            prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
            prog_attr(&target, 0x6000, 0, w, SEL_CLASS, 0x9000, w);
            target.borrow_mut().set_word(0x8000, 3);
            target.borrow_mut().set_word(0x9000, 3);
            let mut side = ObjectStart::default();
            let mut fetch = |arg| {
                if arg == failed {
                    None
                } else {
                    Some(if arg == row.template_args[0] {
                        0x4000
                    } else if arg == row.template_args[2] {
                        0x6000
                    } else {
                        1
                    })
                }
            };
            let (r, b) = readers(&target);
            crate::object_flow::capture_request_pairs(&mut side, &row, layout, &mut fetch, r, b);
            assert_eq!(
                target.borrow().log_len,
                0,
                "unknown peer span cannot authorize any value"
            );
            assert_ne!(side.flags & ofl::ARG_READ_FAILURE as u16, 0);
            for out in side.requested {
                assert_eq!(out.flags, alf::UNINSPECTED);
                assert_eq!(out.inspected, 0);
            }
        }
        let target = fresh(w);
        let mut side = ObjectStart::default();
        let mut fetch = |arg| {
            Some(if arg == row.template_args[0] {
                0x4000
            } else if arg == row.template_args[2] {
                0x6000
            } else {
                0
            })
        };
        let (r, b) = readers(&target);
        crate::object_flow::capture_request_pairs(&mut side, &row, layout, &mut fetch, r, b);
        assert_eq!(side.flags, 0);
        assert_eq!(target.borrow().log_len, 0);
        for out in side.requested {
            assert_eq!(out.flags, 0);
            assert_eq!(out.inspected, 0);
        }
    }
}

#[test]
fn streamed_actual_pair_body_disjoint_and_refused_derives_are_unchanged() {
    use crate::object_wire::{canonical_object_wire, ObjectStart, OBJECT_DERIVE_UNAVAILABLE};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        let target = fresh(w);
        prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
        prog_attr(&target, 0x6000, 0, w, SEL_CLASS, 0x9000, w);
        target.borrow_mut().set_word(0x8000, 3);
        target.borrow_mut().set_word(0x9000, 4);
        target.borrow_mut().set_word(0x4000 + 3 * w, 0x11);
        let row = canonical_object_wire(fid("C_GenerateKeyPair"));
        let mut side = ObjectStart::default();
        let mut fetch = |arg| {
            Some(if arg == row.template_args[0] {
                0x4000
            } else if arg == row.template_args[2] {
                0x6000
            } else if arg == row.template_args[1] {
                2
            } else {
                1
            })
        };
        let (r, b) = readers(&target);
        crate::object_flow::capture_request_pairs(&mut side, &row, layout, &mut fetch, r, b);
        assert_eq!(side.requested[0].cells[0].status, ast::VALUE);
        assert_eq!(side.requested[0].cells[0].value, 3);
        assert_eq!(side.requested[1].cells[0].status, ast::VALUE);
        assert_eq!(side.requested[1].cells[0].value, 4);
        assert_no_read_of(&target, 0x4000 + 4 * w);
        assert_no_read_of(&target, 0x4000 + 5 * w);
        for name in ["C_DeriveKey", "C_SetAttributeValue"] {
            let target = fresh(w);
            let row = canonical_object_wire(fid(name));
            let mut side = ObjectStart {
                derive: OBJECT_DERIVE_UNAVAILABLE,
                ..Default::default()
            };
            let mut acquired = 0;
            let (r, b) = readers(&target);
            crate::object_flow::capture_request_pairs(
                &mut side,
                &row,
                layout,
                &mut |_| {
                    acquired += 1;
                    Some(0x4000)
                },
                r,
                b,
            );
            assert_eq!(acquired, 0);
            assert_eq!(target.borrow().log_len, 0);
        }
    }
}
