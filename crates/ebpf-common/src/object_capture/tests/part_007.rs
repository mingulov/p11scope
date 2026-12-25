
#[test]
fn return_gate_exact_finite_roundtrip_and_all_unknown_bits_refuse() {
    use crate::object_flow::{decode_return_gate, encode_return_gate};
    for (layout, code) in [(LinuxLayout::Lp64, 1), (LinuxLayout::Ilp32, 2)] {
        for joined in [false, true] {
            let gate = code | if joined { 4 } else { 0 };
            assert_eq!(encode_return_gate(layout, joined), gate);
            assert_eq!(decode_return_gate(gate), Some((layout, joined)));
        }
        for bit in 3..32 {
            assert_eq!(decode_return_gate(code | 4 | (1 << bit)), None);
        }
    }
    for gate in [0, 3, 4, 7, u32::MAX] {
        assert_eq!(decode_return_gate(gate), None);
    }
}

#[test]
fn return_gate_actual_fill_keeps_full_width_and_continuity_authority() {
    use crate::object_flow::adapter_fill_return_control;
    use crate::object_wire::{canonical_object_wire, ObjectStart};
    let row = canonical_object_wire(fid("C_DeriveKey"));
    let descriptor = row.function + 1;
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let good_gate = if layout == LinuxLayout::Lp64 { 5 } else { 6 };
        for gate in [0, 3, 4, 7]
            .into_iter()
            .chain((3..32).map(|bit| good_gate | (1 << bit)))
        {
            let target = fresh(layout.word_bytes() as u64);
            let mut side = ObjectStart {
                phase: 2,
                descriptor_index: descriptor,
                derive: 1,
                result_ptrs: [0x8000, 0],
                ..Default::default()
            };
            assert!(!adapter_fill_return_control(
                Some(&mut side),
                descriptor,
                Some(&row),
                0,
                capture::MECHANISM_VALUE,
                0x21,
                gate,
                word_reader(&target)
            ));
            assert_eq!(target.borrow().log_len, 0);
            assert_eq!(side.phase, 2);
        }
        for (gate, rv, status, mech, filled, reads) in [
            (good_gate, 0, capture::MECHANISM_VALUE, 0x21, true, 1),
            (good_gate & !4, 0, capture::MECHANISM_VALUE, 0x21, false, 0),
            (good_gate | 8, 0, capture::MECHANISM_VALUE, 0x21, false, 0),
            (
                good_gate,
                1u64 << 32,
                capture::MECHANISM_VALUE,
                0x21,
                true,
                0,
            ),
            (
                good_gate,
                0,
                capture::MECHANISM_VALUE,
                (1u64 << 32) | 0x21,
                true,
                0,
            ),
            (
                good_gate,
                0,
                (1u32 << 16) | capture::MECHANISM_VALUE,
                0x21,
                true,
                0,
            ),
        ] {
            let target = fresh(layout.word_bytes() as u64);
            target.borrow_mut().set_word(0x8000, 0x1234);
            let mut side = ObjectStart {
                phase: 2,
                descriptor_index: descriptor,
                derive: 1,
                result_ptrs: [0x8000, 0],
                ..Default::default()
            };
            assert_eq!(
                adapter_fill_return_control(
                    Some(&mut side),
                    descriptor,
                    Some(&row),
                    rv,
                    status,
                    mech,
                    gate,
                    word_reader(&target)
                ),
                filled
            );
            assert_eq!(target.borrow().log_len, reads);
            assert_eq!(side.phase, if filled { 3 } else { 2 });
            if reads == 1 {
                assert_eq!(side.result_ptrs[0], 0x1234);
                assert_eq!(side.result_statuses[0], hst::VALUE);
            }
        }
    }
}

#[test]
fn return_gate_actual_emitters_refuse_unknown_bits_and_unjoined_without_reads() {
    use crate::object_flow::{adapter_emit_find_control, adapter_emit_get_control};
    use crate::object_wire::{canonical_object_wire, ObjectCallWire, ObjectStart};
    for name in ["C_FindObjects", "C_GetAttributeValue"] {
        let row = canonical_object_wire(fid(name));
        let descriptor = row.function + 1;
        let side = ObjectStart {
            phase: 3,
            descriptor_index: descriptor,
            find_capacity: 1,
            find_count_ptr: 0x9000,
            result_ptrs: [0x8000, 0],
            ..Default::default()
        };
        let mut invalid = std::vec![1, 2, 0, 3, 4, 7, u32::MAX];
        for bit in 3..32 {
            invalid.push(5 | (1 << bit));
            invalid.push(6 | (1 << bit));
        }
        for gate in invalid {
            let target = fresh_lp64();
            let (r, b) = readers(&target);
            let mut tail = ObjectCallWire::default();
            let ok = unsafe {
                if name == "C_FindObjects" {
                    adapter_emit_find_control(
                        &mut tail,
                        Some(&side),
                        descriptor,
                        Some(&row),
                        0,
                        gate,
                        r,
                    )
                } else {
                    adapter_emit_get_control(
                        &mut tail,
                        Some(&side),
                        descriptor,
                        Some(&row),
                        0,
                        gate,
                        r,
                        b,
                    )
                }
            };
            assert!(!ok);
            assert_eq!(target.borrow().log_len, 0);
        }
        let target = fresh_lp64();
        target.borrow_mut().set_word(0x9000, 1);
        target.borrow_mut().set_word(0x8000, 0x1234);
        let (r, b) = readers(&target);
        let mut tail = ObjectCallWire::default();
        assert!(unsafe {
            if name == "C_FindObjects" {
                adapter_emit_find_control(&mut tail, Some(&side), descriptor, Some(&row), 0, 5, r)
            } else {
                adapter_emit_get_control(&mut tail, Some(&side), descriptor, Some(&row), 0, 5, r, b)
            }
        });
        if name == "C_FindObjects" {
            assert_eq!(tail.find_handles[0], 0x1234);
            assert_eq!(tail.find_len, 1);
        }
    }
}

#[test]
fn streamed_actual_get_arguments_missing_is_uninspected_and_zero_is_empty() {
    use crate::object_flow::{capture_get_template, production_capture_get_return};
    use crate::object_wire::{canonical_object_wire, ObjectAttributeListWire, ObjectStart};
    let row = canonical_object_wire(fid("C_GetAttributeValue"));
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for missing in [Some(row.template_args[0]), Some(row.template_args[1]), None] {
            let target = fresh(w);
            prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
            let mut side = ObjectStart::default();
            // Reuse must clear stale retained pointers before marking failed args.
            side.slots[0].kind = ak::CLASS;
            side.slots[0].value_ptr = 0xdead;
            side.get_inspected = 1;
            let mut fetch = |arg| {
                if missing == Some(arg) {
                    None
                } else {
                    Some(if arg == row.template_args[0] {
                        0x4000
                    } else if missing.is_none() {
                        0
                    } else {
                        1
                    })
                }
            };
            capture_get_template(&mut side, &row, layout, &mut fetch, word_reader(&target));
            assert_eq!(target.borrow().log_len, 0);
            assert_eq!(side.get_inspected, 0);
            assert_eq!(side.slots[0].value_ptr, 0);
            let mut out = ObjectAttributeListWire::default();
            let (r, b) = readers(&target);
            production_capture_get_return(
                &side,
                0,
                ReturnAuthority::AUTHORIZED,
                layout,
                &mut out,
                r,
                b,
            );
            assert_eq!(
                out.flags,
                if missing.is_some() {
                    alf::UNINSPECTED
                } else {
                    0
                }
            );
            assert_eq!(out.inspected, 0);
            assert_eq!(target.borrow().log_len, 0);
            assert_eq!(
                side.flags & ofl::ARG_READ_FAILURE as u16,
                if missing.is_some() {
                    ofl::ARG_READ_FAILURE as u16
                } else {
                    0
                }
            );
        }
    }
}

#[test]
fn streamed_attribute_stride_matches_wide_arithmetic_at_overflow_boundaries() {
    for (layout, stride) in [(LinuxLayout::Lp64, 24u64), (LinuxLayout::Ilp32, 12u64)] {
        let limit = u64::MAX / stride;
        for count in [0, 1, 7, 8, 9, limit - 1, limit, limit + 1, u64::MAX] {
            // Independent widened arithmetic stays host-test-only. Production
            // must preserve this result without generating a wide BPF multiply.
            let expected = u128::from(count) * u128::from(stride);
            let expected = if expected <= u128::from(u64::MAX) {
                Some(expected as u64)
            } else {
                None
            };
            assert_eq!(attribute_table_span(count, layout), expected);
            for base in [0, 1, 0x4000, u64::MAX - 23, u64::MAX] {
                let wide = u128::from(base) + u128::from(count) * u128::from(stride);
                let last = wide + u128::from(stride) - 1;
                let max = if layout == LinuxLayout::Lp64 {
                    u128::from(u64::MAX)
                } else {
                    u128::from(u32::MAX)
                };
                let expected = if wide != 0 && last <= max {
                    let slot = wide as u64;
                    let w = layout.word_bytes() as u64;
                    Some((slot, slot + w, slot + 2 * w))
                } else {
                    None
                };
                assert_eq!(attribute_header_addresses(base, count, layout), expected);
            }
        }
    }
}

#[test]
fn streamed_get_retained_index_boundary_refuses_before_target_reads() {
    use crate::object_wire::{ObjectAttributeListWire, ObjectStart};
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for index in [0u8, 8, 255] {
            let target = fresh(w);
            prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
            target.borrow_mut().set_word(0x8000, 3);
            let mut side = ObjectStart {
                get_template_base: 0x4000,
                inspected_header_end: 0x4000 + 8 * 3 * w,
                get_inspected: 255,
                ..Default::default()
            };
            side.slots[0].kind = ak::CLASS;
            side.slots[0].slot_index = index;
            side.slots[0].value_ptr = 0x8000;
            side.slots[0].entry_capacity = w;
            let mut out = ObjectAttributeListWire::default();
            let (r, b) = readers(&target);
            crate::object_flow::production_capture_get_return(
                &side,
                CKR_OK,
                ReturnAuthority::AUTHORIZED,
                layout,
                &mut out,
                r,
                b,
            );
            assert_eq!(out.inspected, 8);
            if index == 0 {
                assert_eq!(out.cells[0].status, ast::VALUE);
                assert_eq!(out.cells[0].value, 3);
            } else {
                assert_eq!(target.borrow().log_len, 0);
                assert!(out.cells == [ObjectAttributeWire::default(); 8]);
            }
        }
    }
}

#[test]
fn completed_event_in_place_initializes_all_bytes_from_owned_facts() {
    use crate::object_flow::{fill_call_event, ReturnEventFacts};
    use crate::{CallStart, Event, ImageIdentity};
    let start = CallStart {
        ts_ns: 900,
        session: 2,
        slot_id: 3,
        mechanism: 4,
        mechanism_ptr: u64::MAX,
        flags: 5,
        out_ptr: u64::MAX - 1,
        user_type: crate::LoginUserType::from_word(2),
        shape: 7,
        p0: 8,
        p1: 9,
        p2: 10,
        async_value: 11,
        attr_types: [12, 13, 14, 15, 16, 17, 18, 19],
        attr_count: 20,
        attr_total: 21,
        attr_bools: 22,
        attr_bools_seen: 23,
        attr_types1: [24, 25, 26, 27, 28, 29, 30, 31],
        attr_count1: 32,
        attr_total1: 33,
        attr_bools1: 34,
        attr_bools_seen1: 35,
        capture: 36,
        target_function: 37,
        object_required: u64::MAX - 2,
        image: ImageIdentity {
            task_cookie: 38,
            exec_id: 39,
        },
    };
    for word in [0, 0x1_0000_0001, u64::MAX] {
        let facts = ReturnEventFacts {
            ts_ns: word,
            duration_ns: word.wrapping_sub(1),
            rv: word.wrapping_sub(2),
            mechanism: word.wrapping_sub(3),
            session: word.wrapping_sub(4),
            async_value: word.wrapping_sub(5),
            capture_flags: 0x8000_0041,
            pid_tgid: word.wrapping_sub(6),
            cgroup_id: word.wrapping_sub(7),
            root_affiliation: word.wrapping_sub(8),
        };
        let expected = Event {
            ts_ns: facts.ts_ns,
            duration_ns: facts.duration_ns,
            pid_tgid: facts.pid_tgid,
            cgroup_id: facts.cgroup_id,
            session: facts.session,
            slot_id: 3,
            mechanism: facts.mechanism,
            flags: 5,
            rv: facts.rv,
            p0: 8,
            p1: 9,
            p2: 10,
            async_value: facts.async_value,
            slot: 40,
            target_function: 37,
            user_type: 2,
            shape: 7,
            attr_types: [12, 13, 14, 15, 16, 17, 18, 19],
            attr_count: 20,
            attr_total: 21,
            attr_bools: 22,
            attr_bools_seen: 23,
            attr_types1: [24, 25, 26, 27, 28, 29, 30, 31],
            attr_count1: 32,
            attr_total1: 33,
            attr_bools1: 34,
            attr_bools_seen1: 35,
            capture: facts.capture_flags,
            event_type: crate::event_type::CALL,
            image: ImageIdentity {
                task_cookie: 38,
                exec_id: 39,
            },
            child_image: ImageIdentity {
                task_cookie: 0,
                exec_id: 0,
            },
            root_affiliation: facts.root_affiliation,
        };
        for poison in [0xA5, 0x5A] {
            let mut actual = core::mem::MaybeUninit::<Event>::uninit();
            // All Event fields are integer scalars/arrays. The frozen Event
            // has no padding; compare all328 bytes, including zero child image.
            unsafe {
                core::ptr::write_bytes(
                    actual.as_mut_ptr().cast::<u8>(),
                    poison,
                    core::mem::size_of::<Event>(),
                );
                fill_call_event(actual.as_mut_ptr(), &start, 40, &facts);
                let actual = core::slice::from_raw_parts(
                    actual.as_ptr().cast::<u8>(),
                    core::mem::size_of::<Event>(),
                );
                let expected = core::slice::from_raw_parts(
                    (&expected as *const Event).cast::<u8>(),
                    core::mem::size_of::<Event>(),
                );
                assert_eq!(actual.len(), 328);
                assert_eq!(actual, expected, "word={word} poison={poison}");
            }
        }
    }
}

#[test]
fn streamed_stable_recheck_preserves_read_order_and_failure_priority() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for failed in 0u8..8 {
            for changed in 0u8..8 {
                let target = fresh(w);
                prog_attr(&target, 0x4000, 0, w, SEL_CLASS, 0x8000, w);
                target.borrow_mut().set_word(0x8000, 3);
                let mut out = crate::object_wire::ObjectAttributeWire::default();
                let flags = stable_attribute_cell(
                    0x4000,
                    0,
                    object_policy::SafeAttributeKind::Class,
                    0x8000,
                    w,
                    layout,
                    &mut out,
                    &mut crate::FnReader(|addr, _layout| {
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
                            Ok([SEL_KEYTYPE, 0x9000, w + 1][index])
                        } else {
                            original
                        }
                    }),
                    &mut |addr, bytes| target.borrow_mut().read_bytes(addr, bytes),
                );
                let expected = if failed != 0 {
                    ast::UNREADABLE
                } else if changed != 0 {
                    ast::CHANGED
                } else {
                    ast::VALUE
                };
                assert_eq!(out.status, expected, "failed={failed} changed={changed}");
                assert_eq!(out.value, if expected == ast::VALUE { 3 } else { 0 });
                assert_eq!(
                    flags,
                    if expected == ast::CHANGED {
                        ofl::CHANGED_METADATA
                    } else {
                        0
                    }
                );
                assert_eq!(
                    target.borrow().log(),
                    &[
                        (READ_WORD, 0x8000, w),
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
fn request_cell_pack_preserves_widths_and_refuses_unknown_bits() {
    // F16 (7.05 PQC): kind 7 packs now; the boundary moves to 8.
    for kind in 0..=7 {
        for status in 0..=10 {
            for list_flags in [0, alf::HEADER_READ_FAILURE] {
                for object_flags in [
                    0,
                    ofl::ALIAS,
                    ofl::CHANGED_METADATA,
                    ofl::ALIAS | ofl::CHANGED_METADATA,
                ] {
                    for value in [0, 1, u16::MAX] {
                        if value != 0 && (kind == 0 || status != ast::VALUE) {
                            continue;
                        }
                        let facts = RequestCellFacts {
                            kind,
                            status,
                            value,
                            list_flags,
                            object_flags,
                        };
                        let packed =
                            pack_request_cell(facts).expect("finite facts fit without truncation");
                        assert_eq!(packed >> 48, 0);
                        assert_eq!(unpack_request_cell(packed), Some(facts));
                    }
                }
            }
        }
    }
    let good = RequestCellFacts {
        kind: 1,
        status: ast::VALUE,
        value: 0xabcd,
        list_flags: alf::HEADER_READ_FAILURE,
        object_flags: ofl::CHANGED_METADATA,
    };
    assert_eq!(pack_request_cell(good), Some(0x1004_abcd_0101));
    for bad in [
        RequestCellFacts { kind: 8, ..good },
        RequestCellFacts {
            kind: u8::MAX,
            ..good
        },
        RequestCellFacts { status: 11, ..good },
        RequestCellFacts {
            status: u8::MAX,
            ..good
        },
        RequestCellFacts { kind: 0, ..good },
        RequestCellFacts {
            status: ast::CHANGED,
            ..good
        },
        RequestCellFacts {
            list_flags: alf::PRESENT,
            ..good
        },
        RequestCellFacts {
            list_flags: alf::TRUNCATED,
            ..good
        },
        RequestCellFacts {
            list_flags: alf::INVALID_SPAN,
            ..good
        },
        RequestCellFacts {
            list_flags: alf::UNINSPECTED,
            ..good
        },
        RequestCellFacts {
            object_flags: ofl::ARG_READ_FAILURE,
            ..good
        },
        RequestCellFacts {
            object_flags: 1 << 8,
            ..good
        },
        RequestCellFacts {
            object_flags: 1 << 31,
            ..good
        },
    ] {
        assert!(pack_request_cell(bad).is_none(), "bad={bad:?}");
    }
    for bit in (48..64).chain([32, 33, 35, 36, 37, 38, 39, 40, 41, 43, 45, 46, 47]) {
        assert!(unpack_request_cell(1 << bit).is_none(), "unknown bit {bit}");
    }
    // F16 (7.05 PQC): packed kind 7 unpacks now; the boundary moves to 8.
    for bad in [8, 0xff, 11 << 8, 0xff << 8, 1 << 16] {
        assert!(unpack_request_cell(bad).is_none(), "bad={bad:#x}");
    }
    assert_eq!(
        unpack_request_cell(request_cell_poison()),
        Some(RequestCellFacts {
            list_flags: alf::HEADER_READ_FAILURE,
            ..RequestCellFacts::default()
        })
    );
}

#[test]
fn request_cell_poison_arguments_never_read_target_memory() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let good = encode_request_cell_tag(0, layout, true).unwrap();
        assert_eq!(decode_request_cell_tag(good), Some((0, layout, true)));
        for index in [8, 0x100, u64::MAX] {
            assert!(encode_request_cell_tag(index, layout, false).is_none());
        }
        let high = if layout == LinuxLayout::Ilp32 {
            1 << 32
        } else {
            u64::MAX - 8
        };
        for (base, count, tag) in [
            (0x4000, 1, good | 8),
            (0x4000, 1, good | (1 << 10)),
            (0x4000, 1, good | (1 << 63)),
            (0x4000, 1, encode_request_cell_tag(7, layout, true).unwrap()),
            (0x4000, 0, good),
            (0, 1, good),
            (high, 1, good),
            (0x4000, u64::MAX, good),
        ] {
            let target = fresh(layout.word_bytes() as u64);
            let (mut r, mut b) = readers(&target);
            assert_eq!(
                request_cell_packed(base, count, tag, 0x6000, 1, &mut r, &mut b),
                request_cell_poison(),
                "base={base:#x} count={count} tag={tag:#x}"
            );
            assert_log(&target, &[]);
        }
        for index in 0..8 {
            for peer in [false, true] {
                let tag = encode_request_cell_tag(index, layout, peer).unwrap();
                assert_eq!(decode_request_cell_tag(tag), Some((index, layout, peer)));
            }
        }
    }
}

#[test]
fn request_cell_preserves_ordered_reads_and_failure_priority() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let w = layout.word_bytes() as u64;
        for mode in 0..11 {
            let target = fresh(w);
            prog_attr(
                &target,
                0x4000,
                0,
                w,
                if mode == 2 {
                    0x11
                } else if mode == 10 {
                    (1 << 32) | SEL_CLASS
                } else {
                    SEL_CLASS
                },
                0x8000,
                w,
            );
            target.borrow_mut().set_word(0x8000, 3);
            let failed = match mode {
                1 => Some(0x4000),
                3 => Some(0x4000 + w),
                4 => Some(0x4000 + 2 * w),
                5 => Some(0x8000),
                _ => None,
            };
            if let Some(address) = failed {
                target.borrow_mut().set_fail(address);
            }
            if mode == 6 {
                target.borrow_mut().script_word(4, 0x4000, SEL_KEYTYPE);
            }
            if (7..=9).contains(&mode) {
                prog_attr(
                    &target,
                    0x6000,
                    0,
                    w,
                    SEL_TOKEN,
                    if mode == 7 { 0x8000 } else { 0x9000 },
                    2,
                );
            }
            if mode == 9 {
                target.borrow_mut().set_fail(0x6000 + w);
            }
            let (mut r, mut b) = readers(&target);
            let facts = unpack_request_cell(request_cell_packed(
                0x4000,
                1,
                encode_request_cell_tag(0, layout, (7..=9).contains(&mode)).unwrap(),
                0x6000,
                1,
                &mut r,
                &mut b,
            ))
            .unwrap();
            let expected = match mode {
                1 => (0, 0, 0, alf::HEADER_READ_FAILURE, 0),
                2 | 10 => (0, 0, 0, 0, 0),
                3 | 4 => (1, ast::UNREADABLE, 0, alf::HEADER_READ_FAILURE, 0),
                5 => (1, ast::UNREADABLE, 0, 0, 0),
                6 => (1, ast::CHANGED, 0, 0, ofl::CHANGED_METADATA),
                7 => (1, ast::ALIAS, 0, 0, ofl::ALIAS),
                9 => (1, ast::VALUE, 3, alf::HEADER_READ_FAILURE, 0),
                _ => (1, ast::VALUE, 3, 0, 0),
            };
            assert_eq!(
                (
                    facts.kind,
                    facts.status,
                    facts.value,
                    facts.list_flags,
                    facts.object_flags
                ),
                expected,
                "mode={mode} layout={layout:?}"
            );
            let mut expected_reads = std::vec![(READ_WORD, 0x4000, w)];
            if ![1, 2, 10].contains(&mode) {
                expected_reads.push((READ_WORD, 0x4000 + w, w));
            }
            if ![1, 2, 3, 10].contains(&mode) {
                expected_reads.push((READ_WORD, 0x4000 + 2 * w, w));
            }
            if (7..=9).contains(&mode) {
                expected_reads.extend([
                    (READ_WORD, 0x6000, w),
                    (READ_WORD, 0x6000 + w, w),
                    (READ_WORD, 0x6000 + 2 * w, w),
                ]);
            }
            if ![1, 2, 3, 4, 7, 10].contains(&mode) {
                expected_reads.push((READ_WORD, 0x8000, w));
                if mode != 5 {
                    expected_reads.extend([
                        (READ_WORD, 0x4000, w),
                        (READ_WORD, 0x4000 + w, w),
                        (READ_WORD, 0x4000 + 2 * w, w),
                    ]);
                }
            }
            assert_log(&target, &expected_reads);
        }
    }
}

#[test]
fn stable_cell_pack_roundtrips() {
    for status in [0u8, 1, 5, 0xFF] {
        for value in [0u16, 1, 0x1234, 0xFFFF] {
            for write_value in [false, true] {
                for contrib in [0u32, ofl::CHANGED_METADATA, u32::MAX] {
                    let (s, v, w, c) =
                        unpack_stable_cell(pack_stable_cell(status, value, write_value, contrib));
                    assert_eq!((s, v, w, c), (status, value, write_value, contrib));
                }
            }
        }
    }
}

#[test]
fn stable_cell_kind_layout_codec_roundtrips() {
    use object_policy::SafeAttributeKind as Kind;
    for kind in [
        Kind::Class,
        Kind::KeyType,
        Kind::Token,
        Kind::ValueLen,
        Kind::ModulusBits,
        Kind::EcParams,
        // F16 (7.05 PQC) reviewed row: kind 7 round-trips.
        Kind::ParameterSet,
    ] {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let code = encode_stable_kind_layout(kind, layout);
            assert_eq!(decode_stable_kind_layout(code), Some((kind, layout)));
        }
    }
    // Unused code 0, above-range codes, bad layout tags, high garbage.
    // F16 (7.05 PQC): kind 7 decodes now; the boundary moves to 8.
    for bad in [0u64, 8, 0xFF, 0x200, 0x201, 1 << 16, u64::MAX] {
        assert_eq!(decode_stable_kind_layout(bad), None, "bad={bad:#x}");
    }
}

#[test]
fn get_slot_layout_codec_roundtrips() {
    for index in 0..8usize {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let code = encode_get_slot_layout(index, layout);
            assert_eq!(decode_get_slot_layout(code), (index, layout));
        }
    }
    // Total codec: layout bit selects Ilp32, low three bits are the index.
    assert_eq!(decode_get_slot_layout(0x1FF), (7, LinuxLayout::Ilp32));
    assert_eq!(decode_get_slot_layout(0x100), (0, LinuxLayout::Ilp32));
    assert_eq!(decode_get_slot_layout(7), (7, LinuxLayout::Lp64));
    assert_eq!(decode_get_slot_layout(8), (0, LinuxLayout::Lp64));
}

#[test]
fn get_slot_result_codec_roundtrips() {
    for flow in [GetSlotFlow::Break, GetSlotFlow::Continue, GetSlotFlow::Done] {
        for contributed in [0u32, 1, 0xFF, u32::MAX] {
            let code = encode_get_slot_result(flow, contributed);
            assert_eq!(decode_get_slot_result(code), (flow, contributed));
        }
    }
    // Total codec: the unreachable tag fails closed by stopping the scan.
    assert_eq!(
        decode_get_slot_result(0xFFFF_FFFF_FFFF_FFFCu64 | 3),
        (GetSlotFlow::Break, u32::MAX)
    );
}

#[test]
fn stable_cell_poison_inputs_publish_nothing() {
    // F16 (7.05 PQC): kind 7 decodes now; the boundary moves to 8.
    for bad in [0u64, 8, 0xFF, 0x200, u64::MAX] {
        let reads = core::cell::Cell::new(0u32);
        let packed = stable_cell_packed(
            0x4000,
            0,
            bad,
            0x8000,
            8,
            &mut crate::FnReader(|_, _| {
                reads.set(reads.get() + 1);
                Ok(0)
            }),
            &mut |_, _| {
                reads.set(reads.get() + 1);
                Ok(())
            },
        );
        assert_eq!(packed, stable_cell_poison(), "bad={bad:#x}");
        assert_eq!(reads.get(), 0, "bad={bad:#x}");
        assert_eq!(unpack_stable_cell(packed), (ast::UNREADABLE, 0, false, 0));
    }
}
