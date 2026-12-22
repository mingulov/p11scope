
// Mutation caught (M01): a KEM entry that never reaches READY
// through the production transaction. Real native ENTRY binding
// -> actual entry adapter -> required-side query predicate ->
// production return -> RETURNING, for the healthy call and every
// finite no-read refusal. The harness never repairs phase: it is
// asserted, never written, between the two production adapters.
// Loud failures keep ENTRY for the caller's loud cleanup.
#[test]
fn kem_entry_to_return_preserves_native_phase() {
    use crate::object_capture::handle_status as hst;
    // Exact native ENTRY writes (task_owner.c): descriptor,
    // action, image pair, entry stamp, OBJECT_PHASE_ENTRY.
    fn native_entry_side(descriptor: u32, action: u8) -> ObjectStart {
        ObjectStart {
            image: ImageIdentity {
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
    // Exact native phase predicate on the required-side query
    // path (task_owner.c): ENTRY/READY/RETURNING pass the range
    // check; a required query additionally demands READY.
    fn required_side_admits(side: &ObjectStart) -> bool {
        matches!(side.phase, 1..=3) && side.phase == 2
    }
    // (encapsulate, layout, template ptr, template count, arg 6,
    // stack cell, kem wired, output non-null, retained result,
    // return reads, return status)
    for (
        variant,
        (
            encapsulate,
            layout,
            template,
            count,
            arg6,
            stack_cell,
            kem_wired,
            output_non_null,
            retained,
            return_reads,
            return_status,
        ),
    ) in [
        // Healthy FULL calls retain the result cell.
        (
            true,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(0x7000u64),
            true,
            true,
            0x7000u64,
            1u32,
            hst::VALUE,
        ),
        (
            true,
            LinuxLayout::Ilp32,
            Some(0x5000u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(0x7000u64),
            true,
            true,
            0x7000u64,
            1,
            hst::VALUE,
        ),
        (
            false,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(9u64),
            Ok(0x7000u64),
            true,
            true,
            0x7000u64,
            1,
            hst::VALUE,
        ),
        (
            false,
            LinuxLayout::Ilp32,
            Some(0x5000u64),
            Some(2u64),
            Some(9u64),
            Ok(0x7000u64),
            true,
            true,
            0x7000u64,
            1,
            hst::VALUE,
        ),
        // P0 finite refusals read nothing.
        (
            true,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(0x7000u64),
            false,
            true,
            0u64,
            0,
            hst::UNREADABLE,
        ),
        (
            false,
            LinuxLayout::Ilp32,
            Some(0x5000u64),
            Some(2u64),
            Some(9u64),
            Ok(0x7000u64),
            false,
            true,
            0,
            0,
            hst::UNREADABLE,
        ),
        // Encapsulation query shapes keep the input only.
        (
            true,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(0x7000u64),
            true,
            false,
            0,
            0,
            hst::UNREADABLE,
        ),
        (
            true,
            LinuxLayout::Ilp32,
            Some(0x5000u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(0x7000u64),
            true,
            false,
            0,
            0,
            hst::UNREADABLE,
        ),
        // Template-header overlap withholds output.
        (
            true,
            LinuxLayout::Lp64,
            Some(0x6FF0u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(0x7000u64),
            true,
            true,
            0,
            0,
            hst::UNREADABLE,
        ),
        // Length-cell overlap withholds output.
        (
            true,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(0x7004u64),
            Ok(0x7000u64),
            true,
            true,
            0,
            0,
            hst::UNREADABLE,
        ),
        // An unreadable arg-7 stack word retains nothing.
        (
            false,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(9u64),
            Err(()),
            true,
            true,
            0,
            0,
            hst::UNREADABLE,
        ),
        // An invalid result-cell span retains the pointer;
        // return marks INVALID_SPAN without reading.
        (
            true,
            LinuxLayout::Lp64,
            Some(0x5000u64),
            Some(2u64),
            Some(0x6000u64),
            Ok(u64::MAX),
            true,
            true,
            u64::MAX,
            0,
            hst::INVALID_SPAN,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let row = kem_row(encapsulate);
        let descriptor = kem_descriptor(encapsulate);
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, template),
                (4, count),
                (5, Some(0x8000)),
                (6, arg6),
                (7, None),
                (0, None),
            ],
            stack_cell,
        );
        let mut side = native_entry_side(descriptor, row.action);
        assert!(
            spy.run(
                Some(&mut side),
                descriptor,
                Some(&row),
                layout,
                0x1000,
                kem_wired,
                output_non_null,
                false,
            ),
            "variant {variant}"
        );
        // The production entry transaction advances ENTRY to
        // READY; the native binding survives the adapter.
        assert_eq!(side.phase, 2, "variant {variant}");
        assert!(required_side_admits(&side), "variant {variant}");
        assert_eq!(side.descriptor_index, descriptor, "variant {variant}");
        assert_eq!(side.action, row.action, "variant {variant}");
        assert_eq!(
            side.image.task_cookie, 0xC0FF_EE00_C0FF_EE00,
            "variant {variant}"
        );
        assert_eq!(
            side.image.exec_id, 0xE9EC_1D00_E9EC_1D00,
            "variant {variant}"
        );
        assert_eq!(side.entry_ns, 0x1111_2222_3333_4444, "variant {variant}");
        assert_eq!(side.result_ptrs, [retained, 0], "variant {variant}");
        // The same row flows into the production return: one
        // result read on the healthy path, zero on every
        // finite refusal, then RETURNING.
        let reads = core::cell::Cell::new(0u32);
        assert!(
            adapter_fill_return(
                Some(&mut side),
                descriptor,
                Some(&row),
                0,
                layout,
                0,
                0,
                true,
                crate::FnReader(|address, _layout| {
                    reads.set(reads.get() + 1);
                    assert_eq!(address, 0x7000, "variant {variant}");
                    Ok(0x777)
                }),
            ),
            "variant {variant}"
        );
        assert_eq!(reads.get(), return_reads, "variant {variant}");
        assert_eq!(
            side.result_statuses,
            [return_status, hst::ABSENT],
            "variant {variant}"
        );
        assert_eq!(
            side.result_ptrs,
            [
                if return_status == hst::VALUE {
                    0x777
                } else {
                    0
                },
                0
            ],
            "variant {variant}"
        );
        assert_eq!(side.phase, 3, "variant {variant}");
    }
    // A wrapping arg-7 stack address refuses loudly: ENTRY is
    // kept for the caller's loud cleanup, never READY.
    let row = kem_row(true);
    let descriptor = kem_descriptor(true);
    let mut spy = KemSpy::new(
        [
            (2, Some(0x1111)),
            (3, Some(0x5000)),
            (4, Some(2)),
            (5, Some(0x8000)),
            (6, Some(0x6000)),
            (7, None),
            (0, None),
        ],
        Ok(0x7000),
    );
    let mut side = native_entry_side(descriptor, row.action);
    assert!(!spy.run(
        Some(&mut side),
        descriptor,
        Some(&row),
        LinuxLayout::Lp64,
        u64::MAX - 15,
        true,
        true,
        false,
    ));
    assert!(spy.reads.is_empty());
    assert_eq!(side.phase, 1);
    assert!(!required_side_admits(&side));
    // Other families pass through untouched: no phase store
    // leaks onto a row the generic fill owns.
    let mut other = kem_row(true);
    other.action = OBJECT_ACTION_DERIVE;
    let mut spy = KemSpy::new(
        [
            (2, Some(0x1111)),
            (3, Some(0x5000)),
            (4, Some(2)),
            (5, Some(0x8000)),
            (6, Some(0x6000)),
            (7, None),
            (0, None),
        ],
        Ok(0x7000),
    );
    let mut side = native_entry_side(descriptor, other.action);
    assert!(spy.run(
        Some(&mut side),
        descriptor,
        Some(&other),
        LinuxLayout::Lp64,
        0x1000,
        true,
        true,
        false,
    ));
    assert_eq!(side.phase, 1);
    assert_eq!(side.inputs, [0, 0]);
    assert_eq!(side.result_ptrs, [0, 0]);
    assert!(spy.fetches.is_empty());
    assert!(spy.reads.is_empty());
}

// Mutation caught (M02): a retained result on a detectable
// ciphertext/result alias, or on an unavailable ciphertext
// bound. Equality, interior overlap, at-or-above-base geometry
// with unknown extent, unreadable arg 5 and a null
// contradicting the non-null S1 verdict all withhold output;
// only a result cell wholly below the known buffer base (or a
// null decapsulation input, which has no span) retains. The
// only target read in every leg is the arg-7 stack slot: no
// ciphertext byte, length value, mechanism or template read.
// The qualified input survives every output-only refusal.
#[test]
fn kem_entry_ciphertext_span_refusals_withhold_output() {
    use crate::object_capture::handle_status as hst;
    // Exact native ENTRY writes (task_owner.c): descriptor,
    // action, image pair, entry stamp, OBJECT_PHASE_ENTRY.
    fn native_entry_side(descriptor: u32, action: u8) -> ObjectStart {
        ObjectStart {
            image: ImageIdentity {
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
    // (encapsulate, layout, arg 5, stack cell, retain?)
    // Withhold legs first: variant 0 is the named RED
    // assertion pre-fix. Template header (0x5000, two slots)
    // and length cell (0x6000) stay disjoint in every leg, so
    // only the ciphertext guard fires.
    for (variant, (encapsulate, layout, arg5, stack_cell, retain)) in [
        // Equality: phKey == pCiphertext withholds.
        (true, LinuxLayout::Lp64, Some(0x7000u64), 0x7000u64, false),
        (false, LinuxLayout::Ilp32, Some(0x7000u64), 0x7000u64, false),
        // Interior overlap from below withholds.
        (true, LinuxLayout::Lp64, Some(0x7004u64), 0x7000u64, false),
        (false, LinuxLayout::Lp64, Some(0x7007u64), 0x7000u64, false),
        // At or above the base with unknown extent withholds.
        (true, LinuxLayout::Lp64, Some(0x6800u64), 0x7000u64, false),
        (false, LinuxLayout::Ilp32, Some(0x6800u64), 0x7000u64, false),
        // An unavailable ciphertext bound withholds.
        (true, LinuxLayout::Lp64, None, 0x7000u64, false),
        (false, LinuxLayout::Ilp32, None, 0x7000u64, false),
        // A null contradicting the non-null S1 verdict
        // withholds: the required bound is unavailable.
        (true, LinuxLayout::Lp64, Some(0u64), 0x7000u64, false),
        // Top-edge interior overlap withholds.
        (
            true,
            LinuxLayout::Lp64,
            Some(u64::MAX - 3),
            u64::MAX - 7,
            false,
        ),
        // Healthy disjoint input/output retains, both
        // functions and ABIs.
        (true, LinuxLayout::Lp64, Some(0x8000u64), 0x7000u64, true),
        (true, LinuxLayout::Ilp32, Some(0x8000u64), 0x7000u64, true),
        (false, LinuxLayout::Lp64, Some(0x8000u64), 0x7000u64, true),
        (false, LinuxLayout::Ilp32, Some(0x8000u64), 0x7000u64, true),
        // Touching the base is disjoint: the cell ends where
        // the buffer begins.
        (true, LinuxLayout::Lp64, Some(0x7008u64), 0x7000u64, true),
        (false, LinuxLayout::Ilp32, Some(0x7004u64), 0x7000u64, true),
        // Top-edge saturated overlap withholds: the cell's
        // inclusive last byte is the ciphertext's first byte,
        // and the overflowing exclusive end refuses.
        (true, LinuxLayout::Lp64, Some(u64::MAX), u64::MAX - 7, false),
        // Top-edge cell wholly below the base retains.
        (true, LinuxLayout::Lp64, Some(u64::MAX), u64::MAX - 8, true),
        // A null decapsulation input has no span: retains.
        (false, LinuxLayout::Lp64, Some(0u64), 0x7000u64, true),
    ]
    .into_iter()
    .enumerate()
    {
        let row = kem_row(encapsulate);
        let descriptor = kem_descriptor(encapsulate);
        let arg7 = if layout == LinuxLayout::Lp64 {
            0x1010u64
        } else {
            0x1020u64
        };
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, arg5),
                (6, if encapsulate { Some(0x6000) } else { Some(9) }),
                (7, None),
                (0, None),
            ],
            Ok(stack_cell),
        );
        let mut side = native_entry_side(descriptor, row.action);
        assert!(
            spy.run(
                Some(&mut side),
                descriptor,
                Some(&row),
                layout,
                0x1000,
                true,
                true,
                false,
            ),
            "variant {variant}"
        );
        // The ciphertext guard withholds the result pointer
        // while the qualified input and READY survive.
        assert_eq!(
            side.result_ptrs,
            if retain { [stack_cell, 0] } else { [0, 0] },
            "variant {variant}"
        );
        assert_eq!(side.phase, 2, "variant {variant}");
        assert_eq!(side.inputs, [0x1111, 0], "variant {variant}");
        assert_eq!(
            side.input_statuses,
            [hst::VALUE, hst::ABSENT],
            "variant {variant}"
        );
        // Approved guard evidence only: input, template
        // scalars, the encapsulation length-cell address, and
        // the ciphertext base. The arg-7 stack slot is the one
        // target read: no ciphertext, length-value, mechanism
        // or template read anywhere.
        assert_eq!(
            spy.fetches,
            if encapsulate {
                alloc::vec![2, 3, 4, 6, 5]
            } else {
                alloc::vec![2, 3, 4, 5]
            },
            "variant {variant}"
        );
        assert_eq!(spy.reads, alloc::vec![arg7], "variant {variant}");
        // The same row flows into the production return: one
        // result read on the disjoint path, zero on every
        // withheld path, then RETURNING.
        let reads = core::cell::Cell::new(0u32);
        assert!(
            adapter_fill_return(
                Some(&mut side),
                descriptor,
                Some(&row),
                0,
                layout,
                0,
                0,
                true,
                crate::FnReader(|address, _layout| {
                    reads.set(reads.get() + 1);
                    assert_eq!(address, stack_cell, "variant {variant}");
                    Ok(0x777)
                }),
            ),
            "variant {variant}"
        );
        assert_eq!(reads.get(), u32::from(retain), "variant {variant}");
        assert_eq!(
            side.result_statuses,
            [
                if retain { hst::VALUE } else { hst::UNREADABLE },
                hst::ABSENT
            ],
            "variant {variant}"
        );
        assert_eq!(side.phase, 3, "variant {variant}");
    }
}

// The build flavor gates acquisition through the actual
// KEM_CAPTURE_WIRED constant, never a literal: FULL builds
// acquire exactly; P0 builds acquire nothing. Runs in both
// configurations (the P0 cell runs this selector plus the
// finite controls, never the FULL positives).
#[test]
fn kem_build_flavor_precedes_acquisition() {
    let p0 = cfg!(feature = "stub-object-attributes");
    assert_eq!(KEM_CAPTURE_WIRED, !p0, "flavor constant matches the build");
    for (encapsulate, layout) in [
        (true, LinuxLayout::Lp64),
        (true, LinuxLayout::Ilp32),
        (false, LinuxLayout::Lp64),
        (false, LinuxLayout::Ilp32),
    ] {
        let row = kem_row(encapsulate);
        let descriptor = kem_descriptor(encapsulate);
        let mut spy = KemSpy::new(
            [
                (2, Some(0x1111)),
                (3, Some(0x5000)),
                (4, Some(2)),
                (5, Some(0x8000)),
                (6, if encapsulate { Some(0x6000) } else { Some(9) }),
                (7, None),
                (0, None),
            ],
            Ok(0x7000),
        );
        let mut side = ObjectStart {
            phase: 1,
            ..ObjectStart::default()
        };
        assert!(spy.run(
            Some(&mut side),
            descriptor,
            Some(&row),
            layout,
            0x1000,
            KEM_CAPTURE_WIRED,
            true,
            false,
        ));
        // Both flavors advance ENTRY to READY through the
        // production adapter; only FULL acquires.
        assert_eq!(side.phase, 2);
        if p0 {
            assert!(spy.fetches.is_empty(), "P0 fetches nothing");
            assert!(spy.reads.is_empty(), "P0 reads nothing");
            assert_eq!(side.inputs, [0, 0]);
            assert_eq!(side.result_ptrs, [0, 0]);
        } else {
            assert_eq!(
                spy.fetches,
                if encapsulate {
                    alloc::vec![2, 3, 4, 6, 5]
                } else {
                    alloc::vec![2, 3, 4, 5]
                }
            );
            assert_eq!(side.inputs, [0x1111, 0]);
            assert_eq!(side.result_ptrs, [0x7000, 0]);
        }
    }
}
