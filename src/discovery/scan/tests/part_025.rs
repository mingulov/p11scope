
/// Re-proof never publishes a stale refutation proof: same-entries
/// rows carry with the proof cleared, while a stale proof beside
/// changed entries rescans to the fresh truth. Every other shape
/// carries cached exactly on equality or genuine prefix extension
/// (matching what the sweep re-decodes); a divergent or shorter
/// fresh row rescans.
#[test]
fn reproof_invalidates_stale_proofs_and_carries_cached_otherwise() {
    let maps = mislabelled_fixture_maps();
    let map_index = MapIndex::new(&maps).unwrap();
    let decode = |snapshot: &[u8]| {
        decode_candidate(
            LinuxLayout::Lp64,
            snapshot,
            0,
            0x7000,
            &map_index,
            &mut CaptureWorkBudget::default(),
            DecodeContext {
                runtime_view: None,
                strict_tail: true,
            },
        )
        .expect("budget must admit the decode")
        .expect("the image must decode")
        .0
    };
    let reprove = |cached: &ScannedTable, extent: &[u8]| {
        reprove_cached_table(
            LinuxLayout::Lp64,
            cached,
            extent,
            &map_index,
            &mut CaptureWorkBudget::default(),
        )
        .carried()
    };
    // Stale proof plus extension: rescan to the fresh truth (the
    // end-to-end twin below pins the published surface).
    let stale = decode(&mislabelled_snapshot(0x0003, 68, 24));
    assert_eq!(stale.decoded_slot_count(), 68);
    assert_eq!(stale.walk, "known_prefix");
    assert!(stale.extension_impossible);
    let extended = mislabelled_snapshot(0x0003, 92, 0);
    assert!(
        reprove(&stale, &extended).is_none(),
        "a stale proof beside changed entries rescans"
    );
    // Stale proof with identical entries: carry with the proof
    // cleared, keeping the monotonic observation flags.
    let mut cached = stale.clone();
    cached.live_return = true;
    let mut fresh_same = stale.clone();
    fresh_same.extension_impossible = false;
    fresh_same.live_return = false;
    let carried = carried_replay_row(&cached, &fresh_same).expect("stale same-entries invalidates");
    assert_eq!(carried.decoded_slot_count(), 68);
    assert!(
        !carried.extension_impossible,
        "the stale refutation is cleared, never published"
    );
    assert!(
        carried.live_return,
        "invalidation preserves monotonic observation flags"
    );
    // Stable rows carry cached.
    let stable = reprove(&stale, &mislabelled_snapshot(0x0003, 68, 24)).expect("stable replays");
    assert_eq!(stable.decoded_slot_count(), 68);
    assert!(stable.extension_impossible);
    // Genuine extension carries cached (matching the sweep).
    let truncated = decode(&mislabelled_snapshot(0x0003, 68, 0));
    assert!(!truncated.extension_impossible);
    let grown = reprove(&truncated, &extended).expect("genuine extension carries cached");
    assert_eq!(grown.decoded_slot_count(), 68);
    assert!(!grown.extension_impossible);
    // A divergent head rescans past a stale proof (the stale
    // branch rejects it beside the changed entries) ...
    let mut divergent = extended.clone();
    divergent[8 + 5 * 8..8 + 6 * 8].copy_from_slice(&0x1600u64.to_le_bytes());
    assert!(
        reprove(&stale, &divergent).is_none(),
        "a divergent head rescans past a stale proof"
    );
    // ... and past the unproved truncated row at the entry-prefix
    // comparison itself: this is the assertion that kills a mutant
    // dropping that check.
    assert!(
        reprove(&truncated, &divergent).is_none(),
        "a divergent head rescans past an unproved prefix"
    );
    // A shorter fresh row rescans: past a full row at the walk
    // check ...
    let full = decode(&mislabelled_snapshot(0x0003, 92, 0));
    assert!(
        reprove(&full, &mislabelled_snapshot(0x0003, 68, 0)).is_none(),
        "a shorter row rescans"
    );
    // ... and past an unproved shorter prefix at the entry-prefix
    // comparison itself.
    let mut shorter = truncated.clone();
    assert!(
        shorter.entries.len() > 60,
        "the truncated row must hold entries past the control cut: {}",
        shorter.entries.len()
    );
    shorter.entries.truncate(60);
    assert!(
        carried_replay_row(&truncated, &shorter).is_none(),
        "an unproved shorter prefix rescans at the prefix matcher"
    );
}

/// End to end: pass one caches a complete 68-slot legacy prefix with
/// a proven refutation; the writable tail then decodes 92 slots under
/// unchanged mappings. Pass two must publish the 92-slot extension
/// with finished-scan evidence — never the cached 68-slot surface.
#[test]
fn replay_pass_publishes_the_extended_table_after_a_writable_tail_change() {
    let mut fixture = BracketFixture::new(8, false);
    // A 3.0 table: 68 valid slots plus 24 file-backed data words,
    // whose structural failure refutes the 92-wide layout.
    let mut table = vec![0u8; 8 + 92 * 8];
    table[..2].copy_from_slice(&[3, 0]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
    }
    for slot in 68..92 {
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&0x4100u64.to_le_bytes());
    }
    std::os::unix::fs::FileExt::write_all_at(&fixture.mem, &table, 0x4800).unwrap();
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules()[0].tables.len(), 1);
    assert_eq!(first.modules()[0].tables[0].decoded_slot_count(), 68);
    assert_eq!(first.modules()[0].tables[0].walk, "known_prefix");
    assert!(
        first.modules()[0].tables[0].extension_impossible,
        "pass one proves the refutation"
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
    // The writable tail now decodes: identical head, valid extension,
    // mappings unchanged.
    for slot in 68..92 {
        std::os::unix::fs::FileExt::write_all_at(
            &fixture.mem,
            &0x9100u64.to_le_bytes(),
            0x4800 + 8 + (slot * 8) as u64,
        )
        .unwrap();
    }
    fixture.maps_reads = 0;
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the extended table publishes exactly once: {:?}",
        second.modules()[0].tables
    );
    assert_eq!(
        second.modules()[0].tables[0].decoded_slot_count(),
        92,
        "pass two publishes the fresh extension, not the cached prefix"
    );
    assert_eq!(second.modules()[0].tables[0].walk, "full");
    assert!(
        !second.modules()[0].tables[0].extension_impossible,
        "the published row carries no stale refutation"
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the fresh decode restores finished-scan evidence"
    );
}

/// An exec between passes (same pid and start time, new image) misses
/// the decode cursor: pass two re-reads the provider instead of
/// replaying rows decoded from the pre-exec address space.
#[test]
fn exec_between_passes_misses_the_decode_cursor() {
    let mut fixture = BracketFixture::new(8, true);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert_eq!(first.unwrap().modules()[0].tables.len(), 1);
    fixture.exe_override = Some(PathBuf::from("/other/binary"));
    fixture.maps_reads = 0;
    fixture.log.borrow_mut().clear();
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "pass two must re-read after an exec, not replay: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the post-exec address space re-decodes under the same layout"
    );
}

/// A module the bracket refused leaves no publishable cursor: neither
/// a completed decode nor cached rows survive a proven mapping change
/// (a transient validation failure, below, keeps a rowless frontier).
#[test]
fn bracket_rejected_module_leaves_no_publishable_cursor() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.maps_b = fixture.maps_b.replace(
        "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    );
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (outcome, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert!(
        outcome
            .unwrap()
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the refused table does not publish"
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "a proven mapping change discards the candidate decode"
    );
}

/// A transient bracket failure (maps B unreadable, generation
/// unproven either way) publishes nothing and caches nothing: bytes
/// the scan could not validate prove nothing, so no frontier, rows or
/// completed decode ride on the unvalidated pass (budget-starved
/// brackets, which keep their rows count-only, are the separate
/// availability path).
#[test]
fn transient_bracket_failure_discards_the_unvalidated_decode() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.fail_open_b = true;
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (outcome, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert!(
        outcome
            .unwrap()
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the unvalidated table does not publish"
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "no frontier or rows ride an unvalidated pass"
    );
}

/// A proven generation loss retires the pid's decode cursors at the
/// scan's own lifecycle boundary: the next pass re-scans fresh instead
/// of replaying rows from a dead generation.
#[test]
fn proven_generation_loss_retires_the_pid_cursors() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.fail_generation = true;
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (outcome, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert!(
        outcome
            .unwrap()
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the generation-lost table does not publish"
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "a proven generation loss retires the pid's cursors"
    );
}

/// An object absent from the current mappings retires its decode
/// cursor: the fresh maps prove it unmapped, so the stale cursor must
/// not linger in progress totals or replay later.
#[test]
fn unmapped_object_retires_its_decode_cursor() {
    let mut fixture = BracketFixture::new(8, true);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    assert_eq!(first.unwrap().modules()[0].tables.len(), 1);
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 0
        }
    );
    let stripped: String = fixture
        .maps_a
        .lines()
        .filter(|line| !line.contains("provider.so"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fixture.maps_a = stripped.clone();
    fixture.maps_b = stripped;
    fixture.maps_reads = 0;
    let (_, carried) = armed_scan_pass(&mut fixture, limits, carried);
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "the unmapped object's cursor retires on the proved maps"
    );
}

/// A refused interface triple is unproven bytes: the sweep must report
/// unfinished so the frontier holds and a later pass retries it with
/// fresh admission. A sweep that reaches loop exit past the refusal
/// would advance the frontier over the triple and lose it forever.
#[test]
fn interface_cardinality_refusal_leaves_the_sweep_unfinished() {
    let maps = parse_maps(
            b"4000-6000 rw-p 00002000 08:01 7 /lib/provider.so\nb000-c000 r--p 00005000 08:01 7 /lib/provider.so\n",
        )
        .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
    };
    let tables = [ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x4800,
        file_offset: Some(0x800),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    let mut snapshot = vec![0u8; 48];
    for (triple, name) in [(0usize, 0xb100u64), (24usize, 0xb200u64)] {
        snapshot[triple..triple + 8].copy_from_slice(&name.to_le_bytes());
        snapshot[triple + 8..triple + 16].copy_from_slice(&0x4800u64.to_le_bytes());
    }
    let mem = tempfile::tempfile().unwrap();
    mem.set_len(0xc000).unwrap();
    {
        use std::os::unix::fs::FileExt as _;
        mem.write_all_at(b"PKCS 11\0", 0xb100).unwrap();
        mem.write_all_at(b"B-UNIQUE\0", 0xb200).unwrap();
    }
    let memory = BracketMemory {
        file: mem,
        log: Default::default(),
        hole: None,
    };
    let limits = || inventory_limits(1 << 20, 1 << 20, 4096, 32768, 4096, 1);
    // Armed: the refusal breaks the sweep at the refused word, so the
    // next pass re-examines exactly what no pass finished.
    let mut armed = CaptureWorkBudget::for_inventory(limits())
        .with_retained_file_facts(RetainedFileFacts::default());
    let window = armed.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = armed.checkpoint(window.clone()).unwrap();
    let mut operation_bytes = 0u64;
    let (found, _) = scan_interfaces_for_layout(
        LinuxLayout::Lp64,
        &snapshot,
        0,
        &memory,
        &tables,
        &index,
        key,
        &mut armed,
        &mut operation_bytes,
        None,
    );
    assert_eq!(found.len(), 1, "one triple admitted under a 1-key ceiling");
    assert_eq!(
        armed.take_iface_swept(),
        (3, false),
        "the refused triple holds the frontier for the next pass"
    );
    armed.finish_scan(scan).unwrap();
    armed.finish_window(window).unwrap();
    // Disarmed (single shot, no next pass): the sweep still examines
    // every triple but reports unfinished, never a clean loop exit.
    let mut bare = CaptureWorkBudget::for_inventory(limits());
    let window = bare.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = bare.checkpoint(window.clone()).unwrap();
    let mut operation_bytes = 0u64;
    let (found, _) = scan_interfaces_for_layout(
        LinuxLayout::Lp64,
        &snapshot,
        0,
        &memory,
        &tables,
        &index,
        key,
        &mut bare,
        &mut operation_bytes,
        None,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(
        bare.take_iface_swept(),
        (4, false),
        "a disarmed sweep examines past the refusal but stays unfinished"
    );
    bare.finish_scan(scan).unwrap();
    bare.finish_window(window).unwrap();
}

/// An anchor-only table split across a pass boundary decodes exactly
/// like a roomy pass: pass one visits the header (direct decode
/// rejects it) and stops before the export anchor; pass two visits
/// the anchor and recovers the header through a bounded lookback
/// instead of skipping it as already examined.
#[test]
fn anchor_only_table_split_across_passes_decodes_like_a_roomy_pass() {
    let maps = mislabelled_fixture_maps();
    let index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 105 * 8];
    snapshot[..8].copy_from_slice(&0xa5a5_0000_0000_e707u64.to_le_bytes());
    // Nonzero filler in words 1..50 defeats the zero-run skip so the
    // work ceiling can stop between header and anchor; words 51..103
    // stay zero so the anchor decode keeps its proven slot shape.
    for word in snapshot[8..50 * 8].as_chunks_mut::<8>().0 {
        word.copy_from_slice(&0x1500u64.to_le_bytes());
    }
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
    let anchors: BTreeMap<u64, Vec<usize>> = BTreeMap::from([(0x1500u64, vec![103usize])]);
    // Pass one: the prologue's anchors are already cached (zero cost);
    // the ceiling stops the sweep after 26 words (header visited at
    // word 0, anchor at word 104 unvisited). Each filler word costs
    // two charges (sweep plus its anchor attempt, which underflows and
    // is skipped), so 1 + 25 * 2 charges sweep words 0..25.
    let mut first = CaptureWorkBudget::default();
    first.set_work_ceiling_for_test(51);
    first.set_table_resume(0, Some(anchors.clone()));
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut first,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(
        tables.is_empty(),
        "the header alone decodes nothing (anchor unvisited)"
    );
    assert!(
        skipped
            .iter()
            .any(|reason| reason.contains(WORK_CEILING_REASON)),
        "pass one stops on its work ceiling: {skipped:?}"
    );
    assert_eq!(
        first.take_table_swept(),
        (26, false),
        "pass one sweeps the header but not the anchor"
    );
    // Pass two resumes at word 26 with the cached anchors.
    let mut second = CaptureWorkBudget::default();
    second.set_table_resume(26, Some(anchors));
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut second,
        Some(&exports),
        &[],
        || Some(0),
    );
    assert!(skipped.is_empty(), "no evidence invented: {skipped:?}");
    let split = tables
        .iter()
        .find(|table| table.address == 0x7000)
        .expect("pass two recovers the header through the visited anchor");
    // The roomy control decodes the same table in one pass.
    let mut roomy = CaptureWorkBudget::default();
    let (tables, _) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &index,
        &mut roomy,
        Some(&exports),
        &[],
        || Some(0),
    );
    let whole = tables
        .iter()
        .find(|table| table.address == 0x7000)
        .expect("the roomy pass decodes the anchor-only table");
    assert_eq!(
        split, whole,
        "the split decode reconciles exactly with the roomy decode"
    );
}

/// Split-pass table reconciliation mirrors one roomy pass's overlap
/// elimination: exact duplicates collapse, a validated shape
/// outranks an overlapping anchored recovery, same-start pairs
/// coexist (the extension retains additional targets), and
/// interfaces re-link onto the final list (a dropped table's
/// interfaces keep their triple evidence with no table link).
#[test]
fn resumed_table_merge_reconciles_like_a_roomy_pass() {
    let table = |address: u64, walk: &'static str, slots: usize| ScannedTable {
        version: (2, 40),
        walk,
        entries: Vec::new(),
        null_entries: vec!["C_Finalize"; 104][..slots].to_vec(),
        unpinned: Vec::new(),
        address,
        file_offset: Some(address),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let validated = table(0x4800, "full", 68);
    let overlapped = table(0x4808, "known_prefix", 104);
    let prefix = table(0x5000, "full", 68);
    let extension = table(0x5000, "known_prefix", 104);
    let (tables, index_map) = reconcile_resumed_tables(
        vec![validated.clone(), overlapped, prefix.clone()],
        vec![validated.clone(), extension.clone()],
        LinuxLayout::Lp64,
    );
    let addresses: Vec<u64> = tables.iter().map(|table| table.address).collect();
    assert_eq!(
        addresses,
        vec![0x4800, 0x5000, 0x5000],
        "the validated shape wins its overlap; same-start pairs coexist"
    );
    assert_eq!(tables[1], prefix, "the same-start validated prefix is kept");
    assert_eq!(
        tables[2], extension,
        "the same-start anchored extension is kept alongside it"
    );
    assert_eq!(
        index_map,
        vec![Some(0), None, Some(1), None, Some(2)],
        "kept positions re-link; dropped positions read None"
    );
    let interface = |table: Option<usize>| ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table,
    };
    let mut interfaces = vec![interface(Some(1)), interface(Some(0)), interface(Some(9))];
    let merged = merge_resumed_module_tables(
        vec![validated.clone()],
        vec![validated],
        &mut interfaces,
        LinuxLayout::Lp64,
    );
    assert_eq!(merged.len(), 1, "exact duplicates collapse to one table");
    assert_eq!(
        interfaces
            .iter()
            .map(|interface| interface.table)
            .collect::<Vec<_>>(),
        vec![None, Some(0), None],
        "interfaces re-link onto the reconciled list"
    );
}

/// An unfinished snapshot defers the rest of the module to the next
/// pass only when resume is armed; single-shot passes keep the
/// historical traversal and sweep on.
#[test]
fn unfinished_snapshot_defers_only_when_resume_is_armed() {
    let armed = CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let bare = CaptureWorkBudget::default();
    assert!(!snapshot_defers_to_next_pass(true, &armed));
    assert!(!snapshot_defers_to_next_pass(true, &bare));
    assert!(snapshot_defers_to_next_pass(false, &armed));
    assert!(
        !snapshot_defers_to_next_pass(false, &bare),
        "single-shot passes keep the historical traversal"
    );
}

/// Advancing a cursor keeps its creation order: progress never moves
/// an object to the tail, so oldest-first resume order survives
/// repeated advances across passes.
#[test]
fn advancing_a_cursor_keeps_its_creation_order() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key_a, _) = decode_cursor_for_test(7, 9, 100, false, 0);
    let (key_b, _) = decode_cursor_for_test(7, 9, 101, false, 0);
    let no_tables: Vec<ScannedTable> = Vec::new();
    let no_ifaces: Vec<ScannedInterface> = Vec::new();
    let advance = |budget: &mut CaptureWorkBudget, key: Option<DecodeCursorKey>, word: u64| {
        record_module_cursor(
            budget,
            key,
            &[],
            SweepFrontier { snapshot: 0, word },
            SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            None,
            false,
            &None,
            &no_tables,
            &no_ifaces,
            &[],
            5,
            0,
            2,
            false,
            &[],
            true,
        );
    };
    advance(&mut budget, Some(key_a.clone()), 5);
    advance(&mut budget, Some(key_b.clone()), 3);
    advance(&mut budget, Some(key_b.clone()), 8);
    advance(&mut budget, Some(key_a.clone()), 10);
    assert_eq!(
        budget.decode_cursor(&key_a).map(|cursor| cursor.seq),
        Some(0),
        "advancing never re-sequences a valid cursor"
    );
    assert_eq!(
        budget.decode_cursor(&key_b).map(|cursor| cursor.seq),
        Some(1),
        "advancing never re-sequences a valid cursor"
    );
    let maps = parse_maps(
            b"1000-2000 r-xp 00000000 08:01 100 /lib/a.so\n3000-4000 r--p 00000000 08:01 100 /lib/a.so\n5000-6000 r-xp 00000000 08:01 101 /lib/b.so\n7000-8000 r--p 00000000 08:01 101 /lib/b.so\n",
        )
        .unwrap();
    let groups = candidate_groups(&maps);
    let ordered: Vec<u64> = budget
        .order_groups_for_resume(7, Some(9), groups)
        .iter()
        .map(|(key, _)| key.inode)
        .collect();
    assert_eq!(
        ordered,
        vec![100, 101],
        "oldest-first order survives repeated advances"
    );
}

/// Budgets that never carried file facts refuse a full map without
/// scanning for evictable entries; a carried budget still reclaims.
#[test]
fn budgets_without_carried_facts_refuse_without_an_eviction_scan() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(7, pin, None),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);

    let mut capture = CaptureWorkBudget::default();
    for inode in 0..CAPTURE_EXPORT_CACHE_ENTRIES as u64 {
        assert!(capture.note_elf_export_facts(key(inode), facts.clone()));
    }
    assert!(!capture.note_elf_export_facts(key(u64::MAX), facts.clone()));
    assert_eq!(
        capture.eviction_scans_count(),
        0,
        "a budget that never carried file facts keeps the O(1) refusal"
    );
    assert_eq!(
        capture.retained_counts().exports,
        CAPTURE_EXPORT_CACHE_ENTRIES
    );

    // The same refusal shape in a carried budget scans and reclaims,
    // so the guard cannot hide a missing eviction.
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    for inode in 0..4u64 {
        assert!(first.note_elf_export_facts(key(inode), facts.clone()));
    }
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert!(second.note_elf_export_facts(key(9), facts));
    assert_eq!(
        second.eviction_scans_count(),
        1,
        "a carried budget does scan for an evictable entry"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}
#[test]
fn inventory_snapshot_read_charges_the_window_not_collection_work() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("library.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let file = File::open(&path).unwrap();
    let size = file.metadata().unwrap().len();
    assert!(size > 0);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let charged = std::sync::Arc::new(std::sync::Mutex::new(0u64));
    let counted = std::sync::Arc::clone(&charged);
    budget.set_collection_work(CollectionWork::new(move |units| {
        *counted.lock().unwrap() += units;
        true
    }));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let snapshot = read_elf_snapshot(&file, &mut budget).unwrap();
    assert_eq!(
        budget.attempted_io_bytes(),
        size,
        "the whole snapshot was read"
    );
    let hook_units = *charged.lock().unwrap();
    assert!(
        hook_units < size.div_ceil(32),
        "snapshot bytes must debit the window, never convert to collection work: \
             {hook_units} hook units for {size} bytes"
    );
    assert_eq!(
        budget.work_units_count(),
        0,
        "snapshot bytes charge the window only"
    );
    let entries = snapshot.table_bounds().table_entries();
    assert!(entries > 0, "the fixture has table entries to charge");
    budget.spend(entries).unwrap();
    assert_eq!(
        budget.work_units_count(),
        entries,
        "parsed entries charge collection work"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// C2: a sparse 2 GiB `.dynsym` refuses as a per-object named gap
/// without draining the pass window: a later object in the same
/// pass still scans, and the repeat rereads nothing.
#[test]
fn inventory_huge_dynsym_is_a_per_object_gap_that_leaves_the_pass_running() {
    let dir = tempfile::tempdir().unwrap();
    let huge_path = dir.path().join("huge-dynsym.so");
    write_sparse_huge_dynsym_elf(&huge_path);
    let small_path = dir.path().join("small.so");
    write_many_phdr_elf(&small_path, 1);
    let huge = File::open(&huge_path).unwrap();
    let small = File::open(&small_path).unwrap();
    assert!(
        crate::discovery::identity::stat_names_the_bytes(&huge)
            && crate::discovery::identity::stat_names_the_bytes(&small),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let huge_key = object_key_of(&huge);
    let small_key = object_key_of(&small);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        64 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let first = provider_facts_for(&huge, huge_key, &[], &mut budget).unwrap_err();
    assert!(
        first.contains("dynamic-symbol table is 2147483648 bytes")
            && first.contains("limit is 67108864"),
        "the oversized span names the whole 64 MiB window, got {first:?}"
    );
    assert!(
        !first.contains("ceiling"),
        "never the pass-wide ceiling, got {first:?}"
    );
    let after_huge = budget.attempted_io_bytes();
    assert!(
        after_huge < 1 << 20,
        "the refused span must not drain the 64 MiB window, charged {after_huge}"
    );
    provider_facts_for(&small, small_key, &[], &mut budget)
        .expect("a later object in the same pass still scans");
    let repeat = provider_facts_for(&huge, huge_key, &[], &mut budget).unwrap_err();
    assert_eq!(repeat, first);
    assert_eq!(
        budget.attempted_io_bytes(),
        after_huge + header_table_bytes(&small),
        "the cached span refusal rereads nothing beyond the small object"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// A library that a package update replaced goes on in the programs that run:
/// its table names its own functions. A table never reaches into another
/// deleted file.
#[test]
fn a_deleted_library_keeps_the_functions_of_its_own_table() {
    let decode = |code: &str| {
        let maps = parse_maps(
            format!(
                "1000-3000 r-xp 00000000 {code}\n\
                 7000-9000 r--p 00002000 08:01 7 /lib/provider.so (deleted)\n"
            )
            .as_bytes(),
        )
        .unwrap();
        decode_candidate(
            LinuxLayout::Lp64,
            &mislabelled_snapshot(0x2802, 68, 0),
            0,
            0x7000,
            &MapIndex::new(&maps).unwrap(),
            &mut CaptureWorkBudget::default(),
            DecodeContext {
                runtime_view: None,
                strict_tail: true,
            },
        )
        .expect("within the budget")
        .map(|(table, _)| table)
    };
    let table = decode("08:01 7 /lib/provider.so (deleted)").expect("its own functions");
    assert_eq!(table.entries.len(), 68);
    assert!(table.entries.iter().all(|entry| {
        entry.object.inode == 7 && entry.object_path == "/lib/provider.so (deleted)"
    }));
    assert!(decode("08:01 8 /lib/other.so (deleted)").is_none());
    assert!(decode("08:01 7 /lib/other.so (deleted)").is_none());
}
