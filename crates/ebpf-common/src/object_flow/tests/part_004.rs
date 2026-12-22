
/// Relay refusals, one per guard: only relay outers open a pending
/// row; only a pending, kindless row takes a fill; only an
/// ordinary V-snapshot with the row's layout and stamp fills it.
#[test]
fn length_relay_refuses_every_other_shape() {
    let layout = LinuxLayout::Lp64;
    for name in [
        "C_Verify",
        "C_VerifyFinal",
        "C_Sign",
        "C_VerifySignatureInit",
        "C_VerifySignatureUpdate",
        "C_VerifyRecover",
        "C_VerifyMessage",
        "C_Initialize",
    ] {
        let mut row = EvidenceStart {
            ev_cell: 7,
            ..EvidenceStart::default()
        };
        assert!(
            !relay_pending_row(&mut row, length_descriptor(name), layout, 1),
            "{name}: not a relay outer"
        );
        assert_evidence_zeroed(&row, name);
    }
    for descriptor in [0, crate::MAX_DESCRIPTORS, u32::MAX] {
        let mut row = EvidenceStart::default();
        assert!(!relay_pending_row(&mut row, descriptor, layout, 1));
        assert_evidence_zeroed(&row, "out of range");
    }
    let mut pending = EvidenceStart::default();
    assert!(relay_pending_row(
        &mut pending,
        length_descriptor("C_VerifySignature"),
        layout,
        0x77
    ));
    let inner = EvidenceStart {
        ev_cell: 256,
        ev_ts_ns: 0x77,
        ev_kind: LENGTH_KIND_VSCALAR,
        ev_layout: OBJECT_LAYOUT_LP64,
        ev_flags: 0,
        reserved: [0; 12],
    };
    // Row-side guards: an ordinary endpoint's row (flags 0), a
    // relayed row, and a pending row that somehow holds a kind.
    let ordinary = EvidenceStart {
        ev_flags: 0,
        ..pending
    };
    let relayed = EvidenceStart {
        ev_flags: EV_FLAG_RELAYED,
        ev_kind: LENGTH_KIND_VSCALAR,
        ev_cell: 64,
        ..pending
    };
    let kinded = EvidenceStart {
        ev_kind: LENGTH_KIND_SCELL,
        ..pending
    };
    for (name, row) in [
        ("ordinary", ordinary),
        ("relayed", relayed),
        ("kinded", kinded),
    ] {
        let mut target = row;
        assert!(
            !relay_fill(&mut target, &inner),
            "{name} row refuses a fill"
        );
        assert!(target == row, "{name} row unchanged");
    }
    // Inner-side guards.
    for (name, bad) in [
        (
            "S-cell inner",
            EvidenceStart {
                ev_kind: LENGTH_KIND_SCELL,
                ..inner
            },
        ),
        (
            "kindless inner",
            EvidenceStart {
                ev_kind: 0,
                ..inner
            },
        ),
        (
            "flagged inner",
            EvidenceStart {
                ev_flags: EV_FLAG_RELAYED,
                ..inner
            },
        ),
        (
            "other layout",
            EvidenceStart {
                ev_layout: OBJECT_LAYOUT_ILP32,
                ..inner
            },
        ),
        (
            "other stamp",
            EvidenceStart {
                ev_ts_ns: 0x78,
                ..inner
            },
        ),
    ] {
        let mut target = pending;
        assert!(!relay_fill(&mut target, &bad), "{name} refused");
        assert!(target == pending, "{name}: row unchanged");
    }
    let mut target = pending;
    assert!(relay_fill(&mut target, &inner), "the control fills");
    // Only a relayed V row takes the length form.
    for (name, row, want) in [
        ("pending", pending, false),
        ("ordinary", ordinary, false),
        ("kinded", kinded, false),
        ("relayed", target, true),
        (
            "relayed flag, S kind",
            EvidenceStart {
                ev_kind: LENGTH_KIND_SCELL,
                ..target
            },
            false,
        ),
    ] {
        assert_eq!(relay_row_relayed(&row), want, "{name}");
    }
}

/// An unreadable V-scalar fetch retains nothing with zero reads.
#[test]
fn length_entry_refuses_unreadable_scalar_fetch() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let mut spy = LengthSpy::new(length_args(&[]), Err(()));
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Verify"), layout, 1),
            "{layout:?}: unreadable scalar refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        assert!(spy.reads.is_empty(), "{layout:?}: zero reads");
    }
}

/// Null and unreadable cells retain nothing with zero reads; the
/// refused shape retains zero (`length_query_no_cell`).
#[test]
fn length_entry_refuses_null_and_unreadable_cells() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for cell in [None, Some(0)] {
            let mut spy = LengthSpy::new(length_args(&[(4, cell), (3, Some(0x10_0000))]), Ok(256));
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                "{layout:?} cell {cell:?}: no retention"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            assert!(spy.reads.is_empty(), "{layout:?}: null cell reads nothing");
        }
        // An unreadable capacity word refuses the same way.
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
            Err(()),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
            "{layout:?}: unreadable capacity refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        assert_eq!(spy.reads.as_slice(), &[0x20_0000]);
    }
}

/// Absurd capacities (above 1 MiB, the anti-bulk bound) and faulting
/// cell spans refuse with a named unavailable, never a guessed bound.
#[test]
fn length_entry_refuses_absurd_capacity_and_span_faults() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for capacity in [LENGTH_CAPACITY_MAX + 1, u64::from(u32::MAX) + 1, u64::MAX] {
            // ia32 words never exceed 32 bits from a real reader; the
            // hostile-width twin below pins the injected case, so skip
            // the unrepresentable capacities here.
            if layout == LinuxLayout::Ilp32 && capacity > u64::from(u32::MAX) {
                continue;
            }
            let mut spy = LengthSpy::new(
                length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
                Ok(capacity),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
                "{layout:?} capacity {capacity}: absurd refuses"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
        }
        // Far-cell geometry pins the 1 MiB bound itself: the cell
        // sits beyond base+capacity for an absurd capacity, so only
        // the bound refuses (disjointness and overflow guards pass).
        // Without the bound this shape would retain.
        let far_capacity = LENGTH_CAPACITY_MAX + 1;
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(0x40_0000)), (3, Some(0x10_0000))]),
            Ok(far_capacity),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
            "{layout:?}: far-cell absurd capacity refuses by the bound"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        // Exactly 1 MiB is admitted (the bound is inclusive): the
        // span [base, base + 1MiB) ends exactly where the disjoint
        // cell starts, so this shape retains.
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
            Ok(LENGTH_CAPACITY_MAX),
        );
        let mut out = EvidenceStart::default();
        assert!(
            spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
            "{layout:?}: exactly 1 MiB is admitted"
        );
        assert_eq!(out.ev_cell, 0x20_0000);
        // A cell whose own word span faults refuses before any read.
        let cell = u64::MAX - 3;
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(cell)), (3, Some(0x10_0000))]),
            Ok(256),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), layout, 1),
            "{layout:?}: faulting cell span refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        assert!(
            spy.reads.is_empty(),
            "{layout:?}: faulting span reads nothing"
        );
    }
}

/// Disjointness twins (§5.1): a cell on or inside
/// `[base, base+C)` refuses, `base+C` overflow refuses, either-side
/// disjointness retains. Overlap never guesses a bound.
#[test]
fn length_entry_disjointness_guards() {
    let word = LinuxLayout::Lp64.word_bytes() as u64;
    let base = 0x10_0000u64;
    let capacity = 256u64;
    // Inside, at the base, one byte inside the end, and straddling
    // the end by one byte: all overlap, all refuse.
    for cell in [
        base,
        base + 1,
        base + capacity - 1,
        base + capacity - word + 1,
    ] {
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(cell)), (3, Some(base))]),
            Ok(capacity),
        );
        let mut out = EvidenceStart::default();
        assert!(
            !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
            "cell {cell:#x} overlaps and refuses"
        );
        assert_evidence_zeroed(&out, "refused retains zero");
        assert_eq!(
            spy.reads.as_slice(),
            &[cell],
            "overlap refuses after the capacity read"
        );
    }
    // Exactly adjacent on either side is disjoint and retains.
    for cell in [base - word, base + capacity] {
        let mut spy = LengthSpy::new(
            length_args(&[(4, Some(cell)), (3, Some(base))]),
            Ok(capacity),
        );
        let mut out = EvidenceStart::default();
        assert!(
            spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
            "adjacent cell {cell:#x} retains"
        );
    }
    // `base + C` overflow refuses (never a saturating bound).
    let mut spy = LengthSpy::new(
        length_args(&[(4, Some(0x20_0000)), (3, Some(u64::MAX - 10))]),
        Ok(256),
    );
    let mut out = EvidenceStart::default();
    assert!(
        !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
        "base+C overflow refuses"
    );
    assert_evidence_zeroed(&out, "refused retains zero");
    // An unreadable base fetch refuses: disjointness against an
    // unknown base is unprovable (fail closed, unlike NULL).
    let mut spy = LengthSpy::new(length_args(&[(4, Some(0x20_0000))]), Ok(256));
    let mut out = EvidenceStart::default();
    assert!(
        !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
        "unreadable base refuses"
    );
    assert_evidence_zeroed(&out, "refused retains zero");
}

/// Null-base rule (§5.1): a NULL base skips the disjointness check
/// and the cell still reads — query shapes read at BPF (userspace
/// drops the value, never classifies it). All six S-shapes,
/// including encapsulate, where this diverges deliberately from the
/// T0 null-ciphertext withhold (T0 needs the extent as a bound;
/// the length cell needs only disjointness).
#[test]
fn length_entry_null_base_reads_query_shapes() {
    let shapes = [
        ("C_Sign", 4, 3),
        ("C_SignRecover", 4, 3),
        ("C_SignFinal", 2, 1),
        ("C_Encrypt", 4, 3),
        ("C_WrapKey", 5, 4),
        ("C_EncapsulateKey", 6, 5),
    ];
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (name, cell_arg, base_arg) in shapes {
            let cell = 0x20_0000u64;
            let mut spy = LengthSpy::new(
                length_args(&[(cell_arg, Some(cell)), (base_arg, Some(0))]),
                Ok(256),
            );
            let mut out = EvidenceStart::default();
            assert!(
                spy.run_entry(&mut out, length_descriptor(name), layout, 1),
                "{name} {layout:?}: NULL base reads (query shape)"
            );
            assert_eq!(out.ev_cell, cell);
            assert_eq!(spy.reads.as_slice(), &[cell]);
        }
    }
}

/// Hostile-width twins: ia32 words with high bits refuse (never a
/// truncated snapshot), while LP64 words pass full-width and
/// unmasked so userspace equality refuses OR-aliases (`1<<16` /
/// `1<<32`) instead of the adapter guessing.
#[test]
fn length_entry_refuses_hostile_widths() {
    // ia32 V-scalar with high bits: refused, nothing retained.
    let mut spy = LengthSpy::new(length_args(&[(4, Some(256 | (1 << 32)))]), Err(()));
    let mut out = EvidenceStart::default();
    assert!(
        !spy.run_entry(
            &mut out,
            length_descriptor("C_Verify"),
            LinuxLayout::Ilp32,
            1
        ),
        "ia32 high-bit scalar refuses"
    );
    assert_evidence_zeroed(&out, "refused retains zero");
    assert!(spy.reads.is_empty());
    // ia32 S-cell capacity with high bits (injected reader): refused.
    let mut spy = LengthSpy::new(
        length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
        Ok(256 | (1 << 32)),
    );
    let mut out = EvidenceStart::default();
    assert!(
        !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Ilp32, 1),
        "ia32 high-bit capacity refuses"
    );
    assert_evidence_zeroed(&out, "refused retains zero");
    // LP64 V-scalar passes full-width and unmasked: the OR-aliased
    // word is held exactly, and finite classification (userspace)
    // refuses it by equality — the adapter never truncates.
    for scalar in [256 | (1 << 16), 256 | (1 << 32)] {
        let mut spy = LengthSpy::new(length_args(&[(4, Some(scalar))]), Err(()));
        let mut out = EvidenceStart::default();
        assert!(
            spy.run_entry(
                &mut out,
                length_descriptor("C_Verify"),
                LinuxLayout::Lp64,
                1
            ),
            "LP64 scalar {scalar:#x} passes unmasked"
        );
        assert_eq!(out.ev_cell, scalar);
    }
    // LP64 S-cell capacity above the bound refuses even when the
    // low word alone names a classifiable length (no masking to
    // manufacture a small capacity).
    let mut spy = LengthSpy::new(
        length_args(&[(4, Some(0x20_0000)), (3, Some(0x10_0000))]),
        Ok(256 | (1 << 32)),
    );
    let mut out = EvidenceStart::default();
    assert!(
        !spy.run_entry(&mut out, length_descriptor("C_Sign"), LinuxLayout::Lp64, 1),
        "LP64 OR-aliased capacity refuses by bound, never masked"
    );
    assert_evidence_zeroed(&out, "refused retains zero");
}

/// Non-evidence descriptors (count-only zero, unlisted functions,
/// info endpoints, out-of-range) retain nothing with zero reads.
#[test]
fn length_entry_rejects_non_evidence_descriptors() {
    use crate::MAX_DESCRIPTORS;
    let mut cases = vec![0, MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX];
    for name in [
        "C_Initialize",
        "C_SignInit",
        "C_GetInfo",
        "C_GetTokenInfo",
        "C_GetMechanismInfo",
    ] {
        cases.push(length_descriptor(name));
    }
    for descriptor in cases {
        for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
            let mut spy = LengthSpy::new(
                length_args(&[
                    (2, Some(0x20_0000)),
                    (3, Some(0x10_0000)),
                    (4, Some(0x20_0000)),
                    (5, Some(0x10_0000)),
                    (6, Some(0x20_0000)),
                ]),
                Ok(256),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, descriptor, layout, 1),
                "descriptor {descriptor} {layout:?}: no retention"
            );
            assert_evidence_zeroed(&out, "refused retains zero");
            assert!(spy.reads.is_empty(), "descriptor {descriptor}: zero reads");
        }
    }
}

/// Fetch-seam twin (§5.1, §8.2): on the positive path the entry
/// adapter fetches exactly the masked positions for all eleven
/// rows on both ABIs — the S cell then its §5.1 base, or the V
/// scalar alone — and on every refusal shape (count-only zero
/// including the narrowed path, unlisted, info, out-of-range)
/// it fetches nothing. The BPF stash prefetches through the
/// same mask, so the spy sees the production fetch set: any
/// extra acquisition fails here.
#[test]
fn length_entry_adapter_fetches_only_masked_positions() {
    use crate::evidence_table::length_entry_fetch_mask;
    use crate::MAX_DESCRIPTORS;
    let s_rows = [
        ("C_Sign", 4u8, 3u8),
        ("C_SignRecover", 4, 3),
        ("C_SignFinal", 2, 1),
        ("C_Encrypt", 4, 3),
        ("C_WrapKey", 5, 4),
        ("C_EncapsulateKey", 6, 5),
    ];
    let v_rows = [
        ("C_Verify", 4u8),
        ("C_VerifyFinal", 2),
        ("C_Decrypt", 2),
        ("C_UnwrapKey", 4),
        ("C_DecapsulateKey", 6),
    ];
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (name, cell_arg, base_arg) in s_rows {
            let cell = 0x20_0000u64;
            let base = 0x10_0000u64;
            let mut spy = LengthSpy::new(
                length_args(&[(cell_arg, Some(cell)), (base_arg, Some(base))]),
                Ok(256),
            );
            let mut out = EvidenceStart::default();
            let descriptor = length_descriptor(name);
            assert!(
                spy.run_entry(&mut out, descriptor, layout, 0x3030),
                "{name} {layout:?}: positive path retains"
            );
            assert_eq!(
                spy.fetches.as_slice(),
                &[cell_arg, base_arg],
                "{name} {layout:?}: cell then base, nothing else"
            );
            let mask = length_entry_fetch_mask(descriptor);
            assert_eq!(
                mask,
                (1 << cell_arg) | (1 << base_arg),
                "{name}: mask covers exactly the fetched words"
            );
        }
        for (name, scalar_arg) in v_rows {
            let mut spy = LengthSpy::new(length_args(&[(scalar_arg, Some(128))]), Ok(256));
            let mut out = EvidenceStart::default();
            let descriptor = length_descriptor(name);
            assert!(
                spy.run_entry(&mut out, descriptor, layout, 0x3030),
                "{name} {layout:?}: positive path retains"
            );
            assert_eq!(
                spy.fetches.as_slice(),
                &[scalar_arg],
                "{name} {layout:?}: scalar alone, nothing else"
            );
            assert_eq!(
                length_entry_fetch_mask(descriptor),
                1 << scalar_arg,
                "{name}: mask covers exactly the fetched word"
            );
        }
        // Refusal shapes fetch nothing on either ABI: the
        // narrowed path resolves descriptor 0, like count-only.
        let mut refused = vec![0, MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX];
        for name in [
            "C_Initialize",
            "C_SignInit",
            "C_GetInfo",
            "C_GetTokenInfo",
            "C_GetMechanismInfo",
        ] {
            refused.push(length_descriptor(name));
        }
        for descriptor in refused {
            let mut spy = LengthSpy::new(
                length_args(&[
                    (1, Some(0x30_0000)),
                    (2, Some(0x20_0000)),
                    (3, Some(0x10_0000)),
                    (4, Some(0x20_0000)),
                    (5, Some(0x10_0000)),
                    (6, Some(0x20_0000)),
                ]),
                Ok(256),
            );
            let mut out = EvidenceStart::default();
            assert!(
                !spy.run_entry(&mut out, descriptor, layout, 1),
                "descriptor {descriptor} {layout:?}: no retention"
            );
            assert!(
                spy.fetches.is_empty(),
                "descriptor {descriptor} {layout:?}: zero fetches"
            );
            assert_eq!(
                length_entry_fetch_mask(descriptor),
                0,
                "descriptor {descriptor}: mask refuses before any fetch"
            );
        }
    }
}

/// Production-boundary acquisition twin (§5.1, §8.2): the BPF
/// stash acquires through the shared
/// `acquire_length_entry_args!` macro, so this spy exercises the
/// actual guarded fetch expression — no downstream seam stands
/// between the spy and the reads. For every length row on both ABIs the
/// fetch sequence is exactly the mask's indices in ascending
/// order, every masked slot is populated with its own word, and
/// the presence mask equals the entry-fetch mask. Every refusal
/// shape resolves a zero mask and fetches nothing: the stash
/// deletes any stale row and returns before the acquisition
/// call. Each single-bit mask fetches exactly its own index,
/// binding every guard to its literal; a failed fetch attempt is
/// still observed while its slot stays zero and unset.
#[test]
fn length_entry_acquisition_fetches_exactly_masked_positions() {
    // No import for the macro: `macro_rules!` textual scope
    // already carries it past its definition in this crate.
    use crate::evidence_table::length_entry_fetch_mask;
    use crate::MAX_DESCRIPTORS;
    // Scripted acquisition run: the production macro with a spy
    // fetch, and index-tagged words, so a swapped slot fails
    // loudly instead of hiding behind a constant. `fail` scripts
    // one failed fetch attempt.
    let run = |layout: LinuxLayout, mask: u8, fail: Option<u8>| {
        let mut fetches = Vec::new();
        let mut fetch = |_: &(), index: u8, _: LinuxLayout| -> Result<u64, ()> {
            fetches.push(index);
            if fail == Some(index) {
                return Err(());
            }
            Ok(0x1_0000 + u64::from(index))
        };
        let mut words = [0u64; 7];
        let mut present: u8 = 0;
        acquire_length_entry_args!(fetch, &(), layout, mask, words, present);
        (fetches, words, present)
    };
    let s_rows: [(&str, [u8; 2]); 6] = [
        ("C_Sign", [3, 4]),
        ("C_SignRecover", [3, 4]),
        ("C_SignFinal", [1, 2]),
        ("C_Encrypt", [3, 4]),
        ("C_WrapKey", [4, 5]),
        ("C_EncapsulateKey", [5, 6]),
    ];
    let v_rows: [(&str, u8); 5] = [
        ("C_Verify", 4),
        ("C_VerifyFinal", 2),
        ("C_Decrypt", 2),
        ("C_UnwrapKey", 4),
        ("C_DecapsulateKey", 6),
    ];
    // The Tier-2 RED controls name these descriptors exactly:
    // 31/C_Encrypt authorizes [3, 4] (an extra seventh-argument
    // fetch reads [3, 4, 6]); 35/C_Decrypt authorizes [2]
    // (swapped bits 1/2 read [1]). Asserted first so a
    // regression fails here with the exact specified signature.
    assert_eq!(length_descriptor("C_Encrypt"), 31);
    assert_eq!(length_descriptor("C_Decrypt"), 35);
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let (fetches, _, _) = run(layout, length_entry_fetch_mask(31), None);
        assert_eq!(
            fetches.as_slice(),
            &[3u8, 4],
            "descriptor 31 (C_Encrypt) {layout:?}"
        );
        let (fetches, _, _) = run(layout, length_entry_fetch_mask(35), None);
        assert_eq!(
            fetches.as_slice(),
            &[2u8],
            "descriptor 35 (C_Decrypt) {layout:?}"
        );
    }
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for (name, sequence) in s_rows {
            let descriptor = length_descriptor(name);
            let mask = length_entry_fetch_mask(descriptor);
            assert_eq!(
                mask,
                (1 << sequence[0]) | (1 << sequence[1]),
                "{name}: mask covers exactly the fetched words"
            );
            let (fetches, words, present) = run(layout, mask, None);
            assert_eq!(
                fetches.as_slice(),
                &sequence,
                "{name} {layout:?}: ascending mask order, nothing else"
            );
            assert_eq!(present, mask, "{name} {layout:?}: presence equals the mask");
            assert_eq!(words[0], 0, "{name} {layout:?}: index 0 never fetched");
            for index in 1..=6u8 {
                let expected = if mask & (1 << index) != 0 {
                    0x1_0000 + u64::from(index)
                } else {
                    0
                };
                assert_eq!(
                    words[index as usize], expected,
                    "{name} {layout:?}: slot {index}"
                );
            }
        }
        for (name, scalar) in v_rows {
            let descriptor = length_descriptor(name);
            let mask = length_entry_fetch_mask(descriptor);
            assert_eq!(
                mask,
                1 << scalar,
                "{name}: mask covers exactly the fetched word"
            );
            let (fetches, words, present) = run(layout, mask, None);
            assert_eq!(
                fetches.as_slice(),
                &[scalar],
                "{name} {layout:?}: scalar alone, nothing else"
            );
            assert_eq!(present, mask, "{name} {layout:?}: presence equals the mask");
            assert_eq!(words[0], 0, "{name} {layout:?}: index 0 never fetched");
            for index in 1..=6u8 {
                let expected = if index == scalar {
                    0x1_0000 + u64::from(index)
                } else {
                    0
                };
                assert_eq!(
                    words[index as usize], expected,
                    "{name} {layout:?}: slot {index}"
                );
            }
        }
        // Single-bit guard binding: each mask bit fetches exactly
        // its own index, binding every guard to its literal.
        for index in 1..=6u8 {
            let (fetches, words, present) = run(layout, 1 << index, None);
            assert_eq!(
                fetches.as_slice(),
                &[index],
                "{layout:?}: bit {index} fetches index {index} alone"
            );
            assert_eq!(
                present,
                1 << index,
                "{layout:?}: bit {index} sets only its presence bit"
            );
            assert_eq!(
                words[index as usize],
                0x1_0000 + u64::from(index),
                "{layout:?}: bit {index} populates its slot"
            );
        }
        // A failed fetch attempt is still an observed
        // acquisition; its slot stays zero and unset.
        let (fetches, words, present) = run(layout, 0x18, Some(3));
        assert_eq!(
            fetches.as_slice(),
            &[3, 4],
            "{layout:?}: the failed attempt is still observed"
        );
        assert_eq!(present, 0x10, "{layout:?}: the failed slot stays unset");
        assert_eq!(words[3], 0, "{layout:?}: the failed slot stays zero");
        assert_eq!(
            words[4], 0x1_0004,
            "{layout:?}: the surviving slot keeps its word"
        );
        // Refusal shapes resolve a zero mask: the stash deletes
        // any stale row and returns before the acquisition call,
        // so the spy observes nothing. A zero mask handed to the
        // shared expression directly fetches nothing either.
        let mut refused = vec![0, MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX];
        for name in [
            "C_Initialize",
            "C_SignInit",
            "C_GetInfo",
            "C_GetTokenInfo",
            "C_GetMechanismInfo",
        ] {
            refused.push(length_descriptor(name));
        }
        for descriptor in refused {
            assert_eq!(
                length_entry_fetch_mask(descriptor),
                0,
                "descriptor {descriptor}: mask refuses before any fetch"
            );
            let (fetches, words, present) = run(layout, 0, None);
            assert!(
                fetches.is_empty(),
                "descriptor {descriptor} {layout:?}: zero fetches"
            );
            assert_eq!(
                present, 0,
                "descriptor {descriptor} {layout:?}: zero presence"
            );
            assert_eq!(
                words, [0u64; 7],
                "descriptor {descriptor} {layout:?}: zero words"
            );
        }
    }
}

/// Terminal CKR_OK reads: S-cells read the word once at the
/// retained cell (query shapes included — BPF cannot tell, so it
/// reads and userspace drops the value); V-scalars resolve to the
/// snapshot with zero reads.
#[test]
fn length_return_reads_terminal_ok() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let cell = 0x20_0000u64;
        let evidence = EvidenceStart {
            ev_cell: cell,
            ev_ts_ns: 0x3030,
            ev_kind: LENGTH_KIND_SCELL,
            ev_layout: layout_code(layout),
            ev_flags: 0,
            reserved: [0; 12],
        };
        let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
        assert_eq!(
            spy.run_return(&evidence, Some(0x3030), CKR_OK, layout, true),
            LengthReturnVerdict::Value(256),
            "{layout:?}: S-cell OK reads"
        );
        assert_eq!(spy.reads.as_slice(), &[cell]);
        // A failed cell read at return is unavailable, never guessed.
        let mut spy = LengthSpy::new(length_args(&[]), Err(()));
        assert_eq!(
            spy.run_return(&evidence, Some(0x3030), CKR_OK, layout, true),
            LengthReturnVerdict::Unavailable,
            "{layout:?}: unreadable cell is unavailable"
        );
        let snapshot = EvidenceStart {
            ev_cell: 256,
            ev_ts_ns: 0x3030,
            ev_kind: LENGTH_KIND_VSCALAR,
            ev_layout: layout_code(layout),
            ev_flags: 0,
            reserved: [0; 12],
        };
        let mut spy = LengthSpy::new(length_args(&[]), Err(()));
        assert_eq!(
            spy.run_return(&snapshot, Some(0x3030), CKR_OK, layout, true),
            LengthReturnVerdict::Value(256),
            "{layout:?}: V-scalar OK resolves the snapshot"
        );
        assert!(spy.reads.is_empty(), "{layout:?}: V return reads nothing");
    }
}

/// BUFFER_TOO_SMALL reads on S-cells only (the provider wrote the
/// exact required length — kept as corroboration userspace-side,
/// never as a completion); V-scalars admit CKR_OK alone.
#[test]
fn length_return_reads_buffer_too_small_on_cells_only() {
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let cell = 0x20_0000u64;
        let evidence = EvidenceStart {
            ev_cell: cell,
            ev_ts_ns: 0x3030,
            ev_kind: LENGTH_KIND_SCELL,
            ev_layout: layout_code(layout),
            ev_flags: 0,
            reserved: [0; 12],
        };
        let mut spy = LengthSpy::new(length_args(&[]), Ok(512));
        assert_eq!(
            spy.run_return(&evidence, Some(0x3030), CKR_BUFFER_TOO_SMALL, layout, true),
            LengthReturnVerdict::Value(512),
            "{layout:?}: S-cell BUFFER_TOO_SMALL reads"
        );
        assert_eq!(spy.reads.as_slice(), &[cell]);
        let snapshot = EvidenceStart {
            ev_cell: 256,
            ev_ts_ns: 0x3030,
            ev_kind: LENGTH_KIND_VSCALAR,
            ev_layout: layout_code(layout),
            ev_flags: 0,
            reserved: [0; 12],
        };
        let mut spy = LengthSpy::new(length_args(&[]), Ok(512));
        assert_eq!(
            spy.run_return(&snapshot, Some(0x3030), CKR_BUFFER_TOO_SMALL, layout, true),
            LengthReturnVerdict::Unavailable,
            "{layout:?}: V-scalar admits CKR_OK alone"
        );
        assert!(spy.reads.is_empty());
    }
}

/// PENDING never reads (async results stay unavailable); failure
/// RVs never read; SIGNATURE_INVALID never admits a verify scalar
/// (K2: a provider may fail fast on a length mismatch, so a
/// rejected input length is ambiguous evidence).
#[test]
fn length_return_refuses_pending_failures_and_signature_invalid() {
    use super::CKR_SIGNATURE_INVALID;
    // PKCS#11 v2.40 CKR values used below: 5 GENERAL_ERROR,
    // 0x30 ARGUMENTS_BAD, 0xC0 SIGNATURE_INVALID, 516 PENDING.
    assert_eq!(CKR_SIGNATURE_INVALID, 192);
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        for kind in [LENGTH_KIND_SCELL, LENGTH_KIND_VSCALAR] {
            let evidence = EvidenceStart {
                ev_cell: if kind == LENGTH_KIND_SCELL {
                    0x20_0000
                } else {
                    256
                },
                ev_ts_ns: 0x3030,
                ev_kind: kind,
                ev_layout: layout_code(layout),
                ev_flags: 0,
                reserved: [0; 12],
            };
            for rv in [CKR_PENDING, 5, 0x30, CKR_SIGNATURE_INVALID] {
                let mut spy = LengthSpy::new(length_args(&[]), Ok(256));
                assert_eq!(
                    spy.run_return(&evidence, Some(0x3030), rv, layout, true),
                    LengthReturnVerdict::Unavailable,
                    "{layout:?} kind {kind}: RV {rv:#x} never reads"
                );
                assert!(
                    spy.reads.is_empty(),
                    "{layout:?} kind {kind}: RV {rv:#x} zero reads"
                );
            }
        }
    }
}
