
#[test]
fn strict_raw_metadata_header_does_not_admit_gnu_property_padding_and_arrays() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_GetFunctionList".to_string(), 0x900)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    // Actual ABI26 LP64 rv64 shape: GNU property value 3 looks like
    // version 3.0, 66 padding words are NULL, and .init_array/.fini_array
    // pointers look like ordinals 66/67. The dynamic tail is not a table.
    // The installed b58 failure admitted its two unknown targets and
    // counted an extra destructor call. None has an own-export anchor.
    let mut snapshot = vec![0u8; 93 * 8];
    snapshot[..8].copy_from_slice(&3u64.to_le_bytes());
    snapshot[(67 * 8)..(68 * 8)].copy_from_slice(&0x1500u64.to_le_bytes());
    snapshot[(68 * 8)..(69 * 8)].copy_from_slice(&0x1600u64.to_le_bytes());
    snapshot[(69 * 8)..(70 * 8)].copy_from_slice(&0xcu64.to_le_bytes());
    let ranges = [(0x2000, 0x2008), (0x2218, 0x2228)];
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &ranges,
        || Some(0),
    );
    assert!(skipped.is_empty(), "metadata is not a provider refusal");
    assert!(
        tables.is_empty(),
        "ELF metadata cannot anchor a strict raw table: {tables:?}"
    );
    assert_eq!(
        budget.table_candidates, 0,
        "reject before admitting decoded table capacity"
    );

    // The same sparse/private layout in ordinary data remains useful:
    // neither NULL count, version label nor target names are filters.
    for word in [0x2802u64, 0x0003, 0x0203] {
        snapshot[..8].copy_from_slice(&word.to_le_bytes());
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
        let table = tables.iter().find(|table| table.address == 0x7000).unwrap();
        assert_eq!(table.entries.len(), 2);
        assert_eq!(table.null_entries.len(), 66);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(
            table.walk,
            if word == 0x2802 {
                "full"
            } else {
                "known_prefix"
            }
        );
    }
    // Explicitly acquired words retain their bounded observation even
    // when the returned address happens to lie in ELF metadata. All-NULL
    // acquisition is different from an unanchored all-zero memory scan.
    for words in [vec![0; 68], vec![0x1500; 68]] {
        let table = decode_observed_words(
            (3, 2),
            &words,
            68,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "full");
        assert_eq!(table.null_entries.len(), if words[0] == 0 { 68 } else { 0 });
    }
}

#[test]
fn strict_raw_metadata_header_requires_exact_elf_owner_provenance() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 69 * 8];
    snapshot[..8].copy_from_slice(&0x2802u64.to_le_bytes());
    snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
    for (inode, ranges, retained) in [
        (7, vec![(0x2000, 0x2008)], false),
        (8, vec![(0x2000, 0x2008)], true),
        (7, vec![(0x1ff8, 0x2000)], true),
        (7, vec![(0x2008, 0x2010)], true),
        (7, vec![(0x1fff, 0x2001)], false),
    ] {
        let exports = ObjectExports {
            object: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode,
            },
            symbols: &[],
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
            &ranges,
            || Some(0),
        );
        assert!(skipped.is_empty());
        assert_eq!(
            tables.iter().any(|table| table.address == 0x7000),
            retained,
            "inode={inode}, ranges={ranges:?}"
        );
    }
}

#[test]
fn raw_metadata_exclusion_uses_the_anchor_word_not_header_or_target() {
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
    let mut snapshot = vec![0u8; 69 * 8];
    snapshot[..8].copy_from_slice(&0xa5a5_0000_0000_e707u64.to_le_bytes());
    snapshot[8..16].copy_from_slice(&0x1500u64.to_le_bytes());
    snapshot[16..24].copy_from_slice(&0x1600u64.to_le_bytes());
    // The actual anchor is file word [0x2008,0x2010). Header-only
    // overlap and adjacent metadata cannot discard a normal data array.
    for (ranges, retained) in [
        (vec![], true),
        (vec![(0x2000, 0x2008)], true),
        (vec![(0x2010, 0x2020)], true),
        (vec![(0x2008, 0x2010)], false),
        (vec![(0x2007, 0x2009)], false),
        (vec![(0x200f, 0x2011)], false),
    ] {
        let (tables, skipped) = detect_tables_with_clock(
            LinuxLayout::Lp64,
            &snapshot,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            Some(&exports),
            &ranges,
            || Some(0),
        );
        assert!(skipped.is_empty());
        assert_eq!(
            tables.iter().any(|table| table.address == 0x7000),
            retained,
            "{ranges:?}"
        );
        // The same readable acquired words remain useful even if an
        // explicit caller actually returned an address in metadata.
        let table = decode_observed_words(
            (7, 231),
            &[0x1500, 0x1600],
            68,
            0x7000,
            &index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(table.entries.len(), 2);
    }
    assert!(raw_anchor_overlaps_metadata(&[(0x100, 0x108)], 0x104, 4));
    assert!(!raw_anchor_overlaps_metadata(&[(0x100, 0x108)], 0x108, 4));
    assert!(raw_anchor_overlaps_metadata(&[], u64::MAX, 8));
}

#[test]
fn aliased_export_tail_charges_one_table_not_one_per_alias() {
    // Mirror of the capacity fixture layout: a 2.40 table whose words
    // past the distinct bodies alias the exported getter. Every alias
    // occurrence is an anchor candidate, but candidates the overlap
    // pass would discard must not charge the table budget: charging one
    // candidate per alias burns ~36 candidates per provider and
    // exhausts the 512-candidate ceiling at 14 providers (952
    // endpoints), starving system scale. Four aliases keep every
    // candidate inside the real table, so exactly one table decodes.
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_GetFunctionList".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    // Anchor address: the r-x mapping runs 0x1000-0x3000 at file
    // offset 0, so file offset 0x500 lands at 0x1500.
    let getter = 0x1500u64;
    let mut snapshot = 0x2802u64.to_le_bytes().to_vec();
    for slot in 0..68u64 {
        let word = if slot == 3 { getter } else { 0x1600 + slot * 8 };
        snapshot.extend_from_slice(&word.to_le_bytes());
    }
    for _ in 0..4 {
        snapshot.extend_from_slice(&getter.to_le_bytes());
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 1, "one real table, no anchor phantoms");
    assert_eq!(tables[0].address, 0x7000);
    assert_eq!(tables[0].version, (2, 40));
    assert_eq!(tables[0].entries.len(), 68);
    assert_eq!(
        budget.table_candidates_count(),
        1,
        "aliases must not charge the table budget"
    );
    assert_eq!(budget.decoded_table_entries_count(), 68);
}

#[test]
fn long_aliased_tail_charges_two_tables_for_thirty_six_aliases() {
    // The full capacity tail: 36 alias occurrences. The first candidate
    // past the real table's end touches but does not overlap it, so the
    // overlap pass keeps it (a second charged table); every later alias
    // overlaps that kept decode and must not charge. Burn per provider
    // drops from ~36 candidates to 2, fitting 121 providers (8192
    // endpoints) in the per-pass budget. The kept adjacent decode is
    // downstream-harmless: its targets repeat the real table's.
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols = [("C_GetFunctionList".to_string(), 0x500)];
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let getter = 0x1500u64;
    let mut snapshot = 0x2802u64.to_le_bytes().to_vec();
    for slot in 0..68u64 {
        let word = if slot == 3 { getter } else { 0x1600 + slot * 8 };
        snapshot.extend_from_slice(&word.to_le_bytes());
    }
    for _ in 0..36 {
        snapshot.extend_from_slice(&getter.to_le_bytes());
    }
    // Pad past the alias run so every candidate decodes a full width.
    for _ in 0..68 {
        snapshot.extend_from_slice(&0u64.to_le_bytes());
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(tables.len(), 2, "real table plus one adjacent decode");
    assert_eq!(tables[0].address, 0x7000);
    assert_eq!(tables[0].entries.len(), 68);
    assert_eq!(
        budget.table_candidates_count(),
        2,
        "one kept adjacent decode, no cascade"
    );
}

#[test]
fn anchor_skip_equal_length_tie_goes_to_the_earlier_start() {
    // D1: unvalidated dominator with equal length but later start,
    // scanned first. The overlap pass (validated desc, length desc,
    // start asc) keeps the earlier start; the skip must mirror it,
    // so the later-scanned earlier candidate is not dominated.
    assert!(
        !super::anchor_kept_dominates(100, 64, false, 90, 64),
        "later start must not dominate an overlapping earlier start of equal length"
    );
    assert!(
        super::anchor_kept_dominates(90, 64, false, 100, 64),
        "earlier start dominates a later start of equal length"
    );
    assert!(
        super::anchor_kept_dominates(100, 72, false, 90, 64),
        "longer decode still dominates a shorter overlap"
    );
    assert!(
        !super::anchor_kept_dominates(90, 64, false, 100, 72),
        "shorter decode never dominates a longer overlap"
    );
}

#[test]
fn private_capacity_tail_exposes_shared_reserve_without_api_name_proof() {
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects, ReconciledModule};
    use crate::plan::{
        AdmissionPolicy, AdmissionScope, build_from_sources_for_policy_scoped,
        classify_scanned_object,
    };

    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    // Exactly the CAPACITY_UNIQUE=32 layout:31 private bodies plus
    // GFL at ordinal3, with remaining observed words aliasing GFL.
    let mut words = vec![0x1500u64; 68];
    for ordinal in 0..31 {
        words[if ordinal < 3 { ordinal } else { ordinal + 1 }] = 0x1600 + ordinal as u64 * 8;
    }
    let mut snapshot = 0x2802u64.to_le_bytes().to_vec();
    for word in words {
        snapshot.extend_from_slice(&word.to_le_bytes());
    }
    let table = decode_exact_table(
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &index,
        &mut CaptureWorkBudget::default(),
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(table.entries.len(), 68);
    assert_eq!(
        table
            .entries
            .iter()
            .map(|entry| entry.file_offset)
            .collect::<BTreeSet<_>>()
            .len(),
        32
    );
    let key = table.entries[0].object;
    let make = |object: u32, mut tables: Vec<ScannedTable>, exports: Vec<(String, u64)>| {
        let path = format!("/owned/{object}.so");
        let key = ObjectKey {
            inode: u64::from(object),
            ..key
        };
        for table in &mut tables {
            for entry in &mut table.entries {
                entry.object = key;
                entry.object_path = path.clone();
            }
        }
        ReconciledModule {
            entry_objects: tables
                .iter()
                .map(|table| vec![PinnedObjectId(object); table.entries.len()])
                .collect(),
            forward_verified: tables
                .iter()
                .map(|table| vec![false; table.entries.len()])
                .collect(),
            object: PinnedObjectId(object),
            exports: exports.into(),
            getter_present: false,
            witness_fault: false,
            scanned: ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                view: ProcessViewId::for_test(object),
                mount_namespace: MountNamespaceId {
                    device: 0,
                    inode: 1,
                },
                key,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                path,
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(ElfAbi::Lp64),
                exports: Vec::new(),
                tables,
                interfaces: Vec::new(),
            },
        }
    };
    let mut tail = make(
        2,
        vec![table.clone()],
        vec![("C_GetFunctionList".into(), 0x500)],
    );
    assert_eq!(
        classify_scanned_object(std::slice::from_ref(&tail)).0,
        "heuristic"
    );
    let score = table_evidence_score(
        0,
        &tail.scanned.tables,
        &[],
        &[],
        &[],
        &ObjectExports {
            object: tail.scanned.key,
            symbols: &tail.exports,
            getter_present: tail.getter_present,
            witness_fault: tail.witness_fault,
        },
    );
    assert!(!table_name_authorized(&score));
    let background = make(
        1,
        (0..120)
            .map(|row| {
                let mut known = table.clone();
                known.live_return = true;
                known.file_offset = Some(0x4000 + row * 1024);
                for (ordinal, entry) in known.entries.iter_mut().enumerate() {
                    entry.file_offset = row * 1024 + ordinal as u64 * 8;
                }
                known
            })
            .collect(),
        Vec::new(),
    );
    let plan = |tail: &ReconciledModule| {
        build_from_sources_for_policy_scoped(
            &[background.clone(), tail.clone()],
            &[],
            &PinnedObjects::empty(),
            AdmissionPolicy::inventory(crate::capacity::InventoryBudget::new(8192, 65536).unwrap()),
            AdmissionScope::Shared,
        )
    };
    let refused = plan(&tail);
    assert_eq!(refused.slots.len(), 8160);
    assert!(
        refused
            .modules_skipped
            .iter()
            .any(|skip| skip.subject == "/owned/2.so" && skip.reason.contains("2048 are reserved")),
        "{:?}",
        refused.modules_skipped
    );
    tail.scanned.tables[0].live_return = true;
    assert_eq!(
        classify_scanned_object(std::slice::from_ref(&tail)).0,
        "corroborated"
    );
    assert_eq!(
        plan(&tail).slots.len(),
        8192,
        "actual publication takes the reserve"
    );
}

#[test]
fn raw_anchor_preparation_honors_the_small_remaining_work_budget() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let symbols: Vec<_> = (0..256)
        .map(|_| ("C_Initialize".to_string(), 0x500))
        .collect();
    let exports = ObjectExports {
        object: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 7,
        },
        symbols: &symbols,
        getter_present: false,
        witness_fault: false,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(DEFAULT_WORK_CEILING - 8));
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &[],
        0x7000,
        &index,
        &mut budget,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(tables.is_empty());
    assert!(
        !skipped.is_empty(),
        "anchor preparation must stop, even with an empty snapshot"
    );
    assert!(budget.work_units_count() <= DEFAULT_WORK_CEILING);
}

#[test]
fn retain_tables_ignores_mapped_data_tail_words_beyond_the_decoded_prefix() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let table = short_prefix_table();
    // Mapped-data tail words (the Fedora typeinfo shape): still no
    // data dependency, still a valid span.
    let snapshot = mislabelled_snapshot(0x0203, 68, 36);
    let mut dependencies = ScanDependencies::default();
    dependencies.retain_tables(
        std::slice::from_ref(&table),
        &snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(!dependencies.invalid_span);
    assert_eq!(
        dependencies.targets.keys().collect::<Vec<_>>(),
        [&0x1000],
        "data tail words are never dependency targets"
    );
}

#[test]
fn exact_table_addresses_n_bounds_reads_to_the_decoded_prefix() {
    let bounded = mislabelled_snapshot(0x0203, 68, 36);
    let prefix =
        exact_table_addresses_n(&bounded, LinuxLayout::Lp64, 68).expect("the decoded prefix reads");
    assert_eq!(prefix.len(), 68);
    assert!(prefix.iter().all(|address| *address == 0x1500));
    let whole = exact_table_addresses_n(&bounded, LinuxLayout::Lp64, 104)
        .expect("the declared layout still reads whole");
    assert_eq!(whole.len(), 104);
    assert_ne!(prefix, whole, "the bound must exclude the tail words");
    assert_eq!(
        whole,
        exact_table_addresses(&bounded, LinuxLayout::Lp64).expect("the unbounded form reads"),
        "the unbounded form keeps reading the declared layout"
    );
    assert_eq!(
        exact_table_addresses_n(&bounded, LinuxLayout::Lp64, 105),
        None,
        "a count wider than the walked layout refuses"
    );
    assert_eq!(
        exact_table_addresses_n(&[0u8; 8], LinuxLayout::Lp64, 68),
        None,
        "a header no layout walks refuses"
    );
}

#[test]
fn decoded_slot_count_sums_entries_nulls_and_unpinned() {
    let mut table = short_prefix_table();
    assert_eq!(table.decoded_slot_count(), 68);
    table.null_entries.push("C_GetFunctionList");
    table.unpinned.push(Skipped {
        subject: "C_GetSlotList".to_string(),
        reason: "entry was not attached".to_string(),
    });
    assert_eq!(
        table.decoded_slot_count(),
        70,
        "holes and moved-aside records stay counted as decoded"
    );
}

/// A stable mapping yields an identical admitted set every pass: a
/// BSS word in the tail span flipping to a version-like value between
/// deep-scan passes (no mapping change) must not admit a second
/// single-entry table. Such churn was once suspected of the Fedora
/// call retirements, but those gaps reproduce with a static scan, so
/// this is sweep-stability hardening, not their cause. This twin pins
/// that stability over the real tail shape (executable-led
/// personality slot, data typeinfo slot, BSS tail).
#[test]
fn mislabelled_68_slot_prefix_stays_stable_when_tail_words_change_between_passes() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    // One mapping-sized snapshot: real table at offset 0 (68 distinct
    // executable slots, Fedora tail with personality + typeinfo), then
    // BSS zeros. Pass B flips one BSS word (slot 99's position) to a
    // version word with a single distinct executable entry behind it.
    fn sweep_snapshot(with_false_version: bool) -> Vec<u8> {
        let mut snapshot = vec![0u8; 2048];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for ordinal in 0..68 {
            let address = 0x1500u64 + ordinal as u64 * 0x10;
            let at = 8 + ordinal * 8;
            snapshot[at..at + 8].copy_from_slice(&address.to_le_bytes());
        }
        // Fedora tail: slot 68 executable (personality), slot 69 data
        // (typeinfo), slots 70..98 file constants (data), slots 99..103
        // BSS (zeros here, the file-tail span).
        let tail = [(68usize, 0x1500u64), (69, 0x4500u64)];
        for (slot, word) in tail {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        for slot in 70..99 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        }
        if with_false_version {
            // BSS counter reaching 515 between passes: a version word
            // at slot 99's position with one new executable entry
            // (offset 0xa00, outside the real 68 distinct offsets
            // 0x500..0x930) behind 67 NULL holes, then data tail.
            let base = 8 + 99 * 8;
            snapshot[base..base + 8].copy_from_slice(&0x0203u64.to_le_bytes());
            snapshot[base + 8..base + 16].copy_from_slice(&0x1a00u64.to_le_bytes());
            for ordinal in 68..104 {
                let at = base + 8 + ordinal * 8;
                snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
            }
        }
        snapshot
    }
    let first = sweep_snapshot(false);
    let second = sweep_snapshot(true);
    let (tables_a, skipped_a) = detect_tables(
        &first,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    let (tables_b, skipped_b) = detect_tables(
        &second,
        0x7000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert!(skipped_a.is_empty(), "{skipped_a:?}");
    assert!(skipped_b.is_empty(), "{skipped_b:?}");
    assert_eq!(
        tables_a.len(),
        1,
        "the first pass finds the real 68-slot table"
    );
    assert_eq!(tables_a[0].entries.len(), 68);
    // The BSS false version must not admit a second table: same count,
    // same entries, same key on both passes with no mapping change.
    assert_eq!(
        tables_b.len(),
        tables_a.len(),
        "a BSS version-like word must not grow the admitted set"
    );
    assert_eq!(
        tables_b, tables_a,
        "the admitted set must be identical when only BSS tail words change"
    );
}
