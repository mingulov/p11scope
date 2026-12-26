
#[test]
fn mislabelled_3x_short_snapshots_refuse_incomplete_or_invalid_legacy_prefixes() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for layout in [LinuxLayout::Lp64, LinuxLayout::Ilp32] {
        let width = layout.word_bytes();
        let mut snapshot = vec![0u8; 69 * width];
        snapshot[0] = 3;
        snapshot[1] = 2;
        for slot in snapshot[width..].chunks_exact_mut(width) {
            slot.copy_from_slice(&0x1500u64.to_le_bytes()[..width]);
        }
        for len in 0..snapshot.len() {
            assert!(
                decode_exact_table(
                    &snapshot[..len],
                    0x7000,
                    layout,
                    &map_index,
                    &mut CaptureWorkBudget::default(),
                    None,
                )
                .unwrap()
                .is_none(),
                "{layout:?}: incomplete legacy prefix at {len} bytes"
            );
        }
        for broken in [0usize, 67] {
            for pointer in [0x4500u64, 0x6000, u64::MAX] {
                let mut invalid = snapshot.clone();
                let at = width + broken * width;
                invalid[at..at + width].copy_from_slice(&pointer.to_le_bytes()[..width]);
                assert!(
                    decode_exact_table(
                        &invalid,
                        0x7000,
                        layout,
                        &map_index,
                        &mut CaptureWorkBudget::default(),
                        None,
                    )
                    .unwrap()
                    .is_none(),
                    "{layout:?}: invalid legacy slot {broken} ({pointer:#x})"
                );
            }
        }
        snapshot[0] = 4;
        assert!(
            decode_exact_table(
                &snapshot,
                0x7000,
                layout,
                &map_index,
                &mut CaptureWorkBudget::default(),
                None,
            )
            .unwrap()
            .is_none(),
            "unknown major versions remain refused"
        );
    }
}

/// Fedora's stock SoftHSM labels its 68-slot 2.x table {3,2}. The scan
/// accepts the complete 68-slot prefix instead of rejecting the table
/// for its unusable 3.x tail.
#[test]
fn mislabelled_3x_table_with_complete_68_prefix_decodes_as_68() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for (word, version, tail) in [
        (0x0203u64, (3u8, 2u8), 36usize),
        (0x0003, (3, 0), 24),
        (0x0103, (3, 1), 24),
    ] {
        let snapshot = mislabelled_snapshot(word, 68, tail);
        let table = decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the table")
        .unwrap_or_else(|| panic!("{version:?} with a complete 68 prefix must decode"));
        assert_eq!(table.version, version, "the declared version stays visible");
        assert_eq!(table.walk, "known_prefix", "{version:?}");
        assert_eq!(table.entries.len(), 68, "{version:?}");
        assert!(table.null_entries.is_empty(), "{version:?}");
        assert!(
            table.entries.iter().all(|entry| entry.file_offset < 0x2000),
            "{version:?}: every entry resolves into the executable mapping"
        );
    }
    // The Fedora tail starts with an executable word (the personality
    // routine) before the unrelated data: the prefix decision waits
    // for the first unusable slot instead of stopping at slot 68.
    let mut snapshot = mislabelled_snapshot(0x0203, 68, 36);
    for slot in 68..71 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .expect("budget must admit the table")
    .expect("an executable-led tail still decodes the 68 prefix");
    assert_eq!((table.version, table.walk), ((3, 2), "known_prefix"));
    assert_eq!(table.entries.len(), 68);
}

#[test]
fn mislabelled_3x_table_with_incomplete_68_prefix_is_rejected() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    // 67 of the first 68 slots valid, one data word inside the prefix.
    for broken in [0usize, 67] {
        let mut snapshot = mislabelled_snapshot(0x0203, 68, 36);
        let at = 8 + broken * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        assert!(
            decode_exact_table(
                &snapshot,
                0x7000,
                LinuxLayout::Lp64,
                &map_index,
                &mut CaptureWorkBudget::default(),
                None,
            )
            .expect("budget must admit the attempt")
            .is_none(),
            "slot {broken} breaks the 68 prefix"
        );
    }
    // An all-NULL 68 prefix is data, not a table.
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for slot in 68..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the attempt")
        .is_none(),
        "an all-NULL 68 prefix is not a table"
    );
    // The complete legacy prefix must be present, independently of
    // the declared extended layout. A 67-slot prefix stays refused.
    let snapshot = mislabelled_snapshot(0x0203, 67, 0);
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the attempt")
        .is_none(),
        "an incomplete legacy prefix is not a table"
    );
}

#[test]
fn mislabelled_3x_table_sweep_finds_single_68_slot_table() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let snapshot = mislabelled_snapshot(0x0203, 68, 36);
    let (tables, skipped) = detect_tables(
        &snapshot,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 1, "the sweep finds the mislabelled table");
    assert_eq!(tables[0].version, (3, 2));
    assert_eq!(tables[0].walk, "known_prefix");
    assert_eq!(tables[0].address, 0x7000);
    assert_eq!(tables[0].entries.len(), 68);
    // The decoded extent is the 68-slot prefix: overlap handling
    // must not swallow the 36 tail bytes as table.
    let (_, len) = decode_candidate(
        LinuxLayout::Lp64,
        &snapshot,
        0,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
        DecodeContext {
            runtime_view: None,
            strict_tail: true,
        },
    )
    .expect("budget must admit the table")
    .expect("offset 0 must decode");
    assert_eq!(len, 8 + 68 * 8);
}

/// A full-extent 3.2-labelled image: valid executable entries at
/// `entries`, NULL holes elsewhere in the legacy prefix, file-backed
/// data words across the whole extension. The sweep must refuse the
/// single-entry shape (a BSS lookalike); the getter path decodes it
/// (the provider's own address rules out a lookalike).
fn sparse_3x_snapshot(entries: &[usize]) -> Vec<u8> {
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
    for &ordinal in entries {
        let at = 8 + ordinal * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
    }
    for ordinal in 68..104 {
        let at = 8 + ordinal * 8;
        snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
    }
    snapshot
}

#[test]
fn sweep_refuses_single_entry_and_zero_entry_3x_lookalikes() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    for entries in [&[0][..], &[][..]] {
        let snapshot = sparse_3x_snapshot(entries);
        let (tables, skipped) = detect_tables(
            &snapshot,
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default(),
        );
        assert!(skipped.is_empty(), "{entries:?}: {skipped:?}");
        assert!(
            tables.is_empty(),
            "{entries:?}: the sweep must refuse a lookalike with fewer than two prefix entries"
        );
    }
    // Positive control: the same tail behind a complete 68-entry
    // prefix still decodes on the sweep, so the refusal above pins
    // the entry count, not the tail shape.
    let full = mislabelled_snapshot(0x0203, 68, 36);
    let (tables, skipped) =
        detect_tables(&full, 0x7000, &map_index, &mut CaptureWorkBudget::default());
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 1, "the full prefix still decodes");
    assert_eq!(tables[0].entries.len(), 68);
}

#[test]
fn exact_decode_accepts_a_getter_returned_single_entry_3x_table() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let snapshot = sparse_3x_snapshot(&[0]);
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .expect("budget must admit the attempt")
    .expect("one validated entry at a provider-returned address decodes");
    assert_eq!(table.version, (3, 2));
    assert_eq!(table.walk, "known_prefix");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.decoded_slot_count(), 68);
    // Zero entries stay refused on the getter path too: no validated
    // slot, no table.
    let empty = sparse_3x_snapshot(&[]);
    assert!(
        decode_exact_table(
            &empty,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the attempt")
        .is_none(),
        "an all-NULL prefix is not a table on any path"
    );
}

/// A decoded mislabelled table: version {3,2}, walk `known_prefix`,
/// 68 entries at the fixture snapshot base.
fn short_prefix_table() -> ScannedTable {
    let device = Device { major: 8, minor: 1 };
    ScannedTable {
        version: (3, 2),
        walk: "known_prefix",
        entries: (0..68)
            .map(|_| ScannedEntry {
                name: "C_Initialize",
                object: ObjectKey { device, inode: 7 },
                object_path: "/lib/provider.so".to_string(),
                file_offset: 0x500,
            })
            .collect(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x2000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }
}

#[test]
fn interface_identity_charges_a_short_prefix_under_its_decoded_count() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let device = Device { major: 8, minor: 1 };
    let table = short_prefix_table();
    let identity = interface_identity(&table, "null", &None, 0, &map_index, None)
        .expect("a file-backed table always has an identity");
    assert_eq!(
        identity.table,
        InterfaceTableKey::File(TableIdentity {
            device,
            inode: 7,
            file_offset: 0x2000,
            version_word: 0x0203,
            usable: 68,
        }),
        "the repeat key charges what the decode admitted"
    );
}

#[test]
fn own_export_corroboration_does_not_depend_on_the_declared_table_label() {
    let mut table = short_prefix_table();
    table.entries.truncate(1);
    table.null_entries = (1..68)
        .map(|ordinal| function_name(ordinal).unwrap())
        .collect();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: table.entries[0].object,
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    for version in [(2, 40), (3, 0), (3, 1), (3, 2)] {
        table.version = version;
        table.walk = if version == (2, 40) {
            "full"
        } else {
            "known_prefix"
        };
        let score = table_evidence_score(0, std::slice::from_ref(&table), &[], &[], &[], &exports);
        assert!(
            score.exports,
            "{version:?}: identical observed positions and exports"
        );
        assert!(table_name_authorized(&score));
        assert!(
            !table_evidence_score(
                0,
                std::slice::from_ref(&table),
                &[],
                &[],
                &[],
                &ObjectExports::NONE
            )
            .exports
        );
    }
}

#[test]
fn observed_runtime_identity_distinguishes_invalid_words_from_null_and_each_other() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n6000-7000 rw-p 00000000 00:00 0\n",
    )
    .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let view = ProcessViewId::for_test(77);
    let mut words = vec![0x1500u64; 68];
    for invalid in [1u64, 2, 0] {
        words[5] = invalid;
        let table = decode_observed_words(
            (7, 231),
            &words,
            68,
            0x6000,
            &index,
            &mut budget,
            Some(view),
        )
        .unwrap()
        .unwrap();
        assert_eq!(table.unpinned.len(), usize::from(invalid != 0));
        assert_eq!(table.null_entries.len(), usize::from(invalid == 0));
        let identity =
            observed_interface_identity(&table, "null", &None, 0, &index, Some(view), &budget)
                .unwrap();
        let InterfaceTableKey::Runtime(key) = identity.table else {
            panic!("anonymous table");
        };
        assert!(budget.runtime_table_already_admitted(&key));
    }
    assert_eq!(budget.admitted_runtime_tables.len(), 3);
    assert_eq!(budget.runtime_table_contents.len(), 1);
    assert_eq!(budget.table_candidates_count(), 3);
}

#[test]
fn raw_extended_export_anchor_is_not_gated_by_header_metadata() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 105 * 8];
    snapshot[..8].copy_from_slice(&0xa5a5_0000_0000_e707u64.to_le_bytes());
    snapshot[104 * 8..105 * 8].copy_from_slice(&0x1500u64.to_le_bytes());
    let symbols = [(function_name(103).unwrap().to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut CaptureWorkBudget::default(),
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty());
    let table = tables
        .iter()
        .find(|table| table.address == 0x7000)
        .expect("the actual export position anchors the observed extension");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].name, function_name(103).unwrap());
    assert_eq!(table.decoded_slot_count(), 104);
    assert_eq!(table.null_entries.len(), 103);
}

/// Busy-host guard twin for the zero-run skip: a version table
/// and an export anchor after a long zero run (the BSS shape of
/// real provider data pages) still decode exactly, with no
/// skipped evidence lost or invented.
#[test]
fn tables_after_a_long_zero_run_still_decode() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let gap_words = 20_000usize;
    let mut snapshot = vec![0u8; (gap_words + 105) * 8];
    let at = gap_words * 8;
    snapshot[at..at + 8].copy_from_slice(&0x2802u64.to_le_bytes());
    snapshot[at + 8..at + 16].copy_from_slice(&0x1500u64.to_le_bytes());
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut CaptureWorkBudget::default(),
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    let table = tables
        .iter()
        .find(|table| table.address == 0x7000 + at as u64)
        .expect("the table after the zero run still decodes");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].name, "C_Initialize");
    // The same run without anchor rescue: two valid but
    // unexported pointers (0x1508 sits in the fixture's r-xp
    // mapping but names no export) still decode at the exact
    // address. Only the header visit finds them, so a skip that
    // overshoots the header loses the table.
    let mut snapshot = vec![0u8; (gap_words + 105) * 8];
    let at = gap_words * 8;
    snapshot[at..at + 8].copy_from_slice(&0x2802u64.to_le_bytes());
    snapshot[at + 8..at + 16].copy_from_slice(&0x1508u64.to_le_bytes());
    snapshot[at + 16..at + 24].copy_from_slice(&0x1508u64.to_le_bytes());
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut CaptureWorkBudget::default(),
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    let table = tables
        .iter()
        .find(|table| table.address == 0x7000 + at as u64)
        .expect("the unanchored table after the zero run still decodes");
    assert_eq!(table.entries.len(), 2);
}

#[test]
fn same_base_extension_anchor_preserves_known_prefix_and_extra_targets() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [
        ("C_Initialize".to_string(), 0x500),
        (function_name(103).unwrap().to_string(), 0x700),
    ];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    for word in [0x2802u64, 0x0003, 0x0103] {
        let mut snapshot = vec![0u8; 105 * 8];
        snapshot[..8].copy_from_slice(&word.to_le_bytes());
        snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
        snapshot[93 * 8..94 * 8].copy_from_slice(&0x1600u64.to_le_bytes());
        snapshot[104 * 8..105 * 8].copy_from_slice(&0x1700u64.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &[],
            || Some(0),
        );
        assert!(skipped.is_empty());
        let targets: BTreeSet<_> = tables
            .iter()
            .filter(|table| table.address == 0x7000)
            .flat_map(|table| table.entries.iter().map(|entry| entry.file_offset))
            .collect();
        assert_eq!(
            targets,
            [0x500, 0x600, 0x700].into_iter().collect(),
            "{word:#x}: a shorter strict shape must not erase independently anchored targets"
        );
        assert!(
            tables
                .iter()
                .enumerate()
                .any(|(at, table)| table.address == 0x7000
                    && table.decoded_slot_count() <= 92
                    && table_evidence_score(at, &tables, &[], &[], &[], &exports).exports),
            "the known prefix retains its exact own-export name evidence"
        );
        assert!(
            tables
                .iter()
                .enumerate()
                .any(|(at, table)| table.address == 0x7000
                    && table.decoded_slot_count() == 104
                    && !table_name_authorized(&table_evidence_score(
                        at,
                        &tables,
                        &[],
                        &[],
                        &[],
                        &exports
                    ))),
            "unproven extension callbacks remain unknown/count-only"
        );
    }
}

#[test]
fn runtime_fingerprint_is_not_reused_for_a_different_decoded_shape() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n6000-7000 rw-p 00000000 00:00 0\n",
    )
    .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let view = ProcessViewId::for_test(78);
    let mut table = decode_observed_words(
        (2, 40),
        &[0x1500; 68],
        68,
        0x6000,
        &index,
        &mut budget,
        Some(view),
    )
    .unwrap()
    .unwrap();
    let before =
        observed_interface_identity(&table, "null", &None, 0, &index, Some(view), &budget).unwrap();
    table.entries[0].file_offset += 1;
    let after =
        observed_interface_identity(&table, "null", &None, 0, &index, Some(view), &budget).unwrap();
    assert_ne!(
        before, after,
        "a stale raw fingerprint cannot replace a changed current table shape"
    );
}

#[test]
fn retain_tables_ignores_unmapped_tail_words_beyond_the_decoded_prefix() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let table = short_prefix_table();
    let mut snapshot = mislabelled_snapshot(0x0203, 68, 36);
    for slot in 68..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&(0x100u64 + slot as u64).to_le_bytes());
    }
    let mut dependencies = ScanDependencies::default();
    dependencies.retain_tables(
        std::slice::from_ref(&table),
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(
        !dependencies.invalid_span,
        "unmapped tail words are outside the decoded span"
    );
    assert_eq!(
        dependencies.targets.keys().collect::<Vec<_>>(),
        [&0x1000],
        "only the executable mapping is a dependency target"
    );
}

#[test]
fn raw_export_anchor_does_not_name_an_unproven_private_callback() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_Initialize".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    for word in [0x2802u64, 0x0003, 0x0103, 0x0203, 0xe707] {
        let mut snapshot = vec![0u8; 69 * 8];
        snapshot[..8].copy_from_slice(&(0xa5a5_0000_0000_0000u64 | word).to_le_bytes());
        snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
        snapshot[16..24].copy_from_slice(&0x1600u64.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &[],
            || Some(0),
        );
        assert!(skipped.is_empty());
        let table = tables
            .iter()
            .find(|table| table.address == 0x7000)
            .expect("valid targets remain observable");
        assert_eq!(table.entries.len(), 2);
        let score = table_evidence_score(0, std::slice::from_ref(table), &[], &[], &[], &exports);
        assert!(
            !score.exports,
            "{word:#x}: the private callback lacks ordinal/name proof"
        );
        assert!(
            !table_name_authorized(&score),
            "uncertain API names stay unknown/count-only"
        );
    }
}

#[test]
fn raw_metadata_preserves_a_real_elf_zero_fill_table_in_the_last_file_page() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/crates/discover/tests/fixture/version_matrix.c"
            ))
            .status()
            .unwrap()
            .success()
    );
    let file = open_object(&path).unwrap();
    let elf = ElfSnapshot::read(&file).unwrap();
    let (facts, _) = ProofMeter::tallied(|m| elf.raw_scan_facts(&["C_GetFunctionList"], &p11scope_manifest::validate::INTERFACE_GETTER_NAMES, m));
    let facts = facts.unwrap();
    let table_va = elf
        .defined_symbol_virtual_address("t240", 69 * 8)
        .unwrap()
        .unwrap();
    let getter_va = elf
        .defined_symbol_virtual_address("C_GetFunctionList", 1)
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    assert_eq!(&bytes[..5], b"\x7fELF\x02");
    let phoff = u64_at(32) as usize;
    let phsize = usize::from(u16_at(54));
    assert_eq!(phsize, 56);
    let metadata = file.metadata().unwrap();
    let device = Device {
        major: u64::from(libc::major(metadata.dev())),
        minor: u64::from(libc::minor(metadata.dev())),
    };
    let object = ObjectKey {
        device,
        inode: metadata.ino(),
    };
    let bias = 0x100_0000u64;
    let mut maps_text = String::new();
    let mut zero_fill_last_page = false;
    // Derive the mapping geometry from this ELF's actual PT_LOADs. A
    // file-named last page contains loader-zeroed bytes after p_filesz;
    // their VMA offset projection does not identify file content.
    for i in 0..usize::from(u16_at(56)) {
        let at = phoff + i * phsize;
        if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
            continue;
        }
        let flags = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        let offset = u64_at(at + 8);
        let va = u64_at(at + 16);
        let filesz = u64_at(at + 32);
        let memsz = u64_at(at + 40);
        let start = va & !4095;
        let end = (va + filesz + 4095) & !4095;
        if va + filesz <= table_va && table_va + 69 * 8 <= end {
            assert!(table_va + 69 * 8 <= va + memsz);
            zero_fill_last_page = true;
        }
        maps_text.push_str(&format!(
            "{:x}-{:x} r{}{}p {:08x} {:x}:{:x} {} {}\n",
            bias + start,
            bias + end,
            if flags & 2 != 0 { 'w' } else { '-' },
            if flags & 1 != 0 { 'x' } else { '-' },
            offset & !4095,
            device.major,
            device.minor,
            object.inode,
            path.display(),
        ));
    }
    assert!(
        zero_fill_last_page,
        "fixture must exercise the real BSS tail"
    );
    let maps = parse_maps(maps_text.as_bytes()).unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 69 * 8];
    snapshot[4 * 8..5 * 8].copy_from_slice(&(bias + getter_va).to_le_bytes());
    let exports = ObjectExports {
        object,
        symbols: &facts.exports,
        getter_present: facts.marker_present,
        witness_fault: facts.witness_fault,
    };
    for (header, walk) in [(0x2802u64, "full"), (0xa5a5_0000_0000_e707, "known_prefix")] {
        snapshot[..8].copy_from_slice(&header.to_le_bytes());
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            bias + table_va,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &facts.excluded_anchor_ranges,
            || Some(0),
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(tables.len(), 1, "zero-fill table is useful: {tables:?}");
        assert_eq!(tables[0].walk, walk);
        assert_eq!(tables[0].entries.len(), 1);
        assert_eq!(tables[0].entries[0].name, "C_GetFunctionList");
        assert_eq!(tables[0].null_entries.len(), 67);
    }
}
