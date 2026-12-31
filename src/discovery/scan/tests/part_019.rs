
/// The consult stats a single path, so a group spanning distinct
/// paths keeps the full path even when forced. Dropping the check
/// stats one alias while the group names another. Both paths name
/// real files (so the identity stat succeeds): without the
/// single-path guard the consult would miss, not skip.
#[test]
fn preopen_consult_skips_multi_path_groups() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("a.so");
    let second = dir.path().join("b.so");
    std::fs::write(&first, b"fake library a").unwrap();
    std::fs::write(&second, b"fake library b").unwrap();
    let entries = [
        preopen_test_entry(first.as_os_str().as_bytes(), 0x1000),
        preopen_test_entry(second.as_os_str().as_bytes(), 0x2000),
    ];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        !preopen_group_single_path(&group, &map_index),
        "distinct paths are not single-path"
    );
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &first,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "a multi-path group keeps the full path"
    );
}

/// The unforced consult runs the real probe plus gate: on this
/// test host's filesystem (never overlayfs or 9p read-only) it
/// skips without reading identity. Removing the gate would miss
/// here instead of skipping.
#[test]
fn preopen_consult_skips_ineligible_filesystem_when_unforced() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::unforced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        !preopen_consult_forced(),
        "this twin runs with the consult unforced"
    );
    let (magic, read_only) =
        preopen_target_fs(&path).expect("the premise probe reads the host filesystem");
    assert!(
        magic != Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC)
            && !(magic == Some(scopekit_identity::file::allowlist::NINE_P_MAGIC) && read_only),
        "premise: this host's filesystem is consult-ineligible (magic={magic:?} \
             read_only={read_only}); on overlayfs or 9p read-only this twin cannot pin the gate"
    );
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "an ineligible filesystem keeps the full path when unforced"
    );
}

/// An unreadable usable path falls back even when forced: the gate
/// is bypassed but the identity stat still fails closed. Dropping
/// the check would consult without identity.
#[test]
fn preopen_consult_skips_unreadable_paths_when_forced() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.so");
    assert!(
        std::fs::metadata(&missing).is_err(),
        "the probe path names no file"
    );
    let entries = [preopen_test_entry(missing.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &missing,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "an unreadable path keeps the full path"
    );
}

/// A getter-matched object re-opens even when forced: its getter
/// logic needs the open file. Dropping the check would serve getter
/// targets from cache (the watch-level T6 twin pins the same guard
/// end to end).
#[test]
fn preopen_consult_skips_getter_objects_when_forced() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("getter.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let target = std::fs::metadata(&path).unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::default();
    budget.set_getter_objects(vec![(target.dev(), target.ino())]);
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "a getter-matched object keeps the full path"
    );
}

/// A refused lookup charge falls back even when forced: the hit
/// path charges its own lookup instead of running uncharged.
/// Dropping the check would consult past budget refusal.
#[test]
fn preopen_consult_skips_when_lookup_budget_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let _force = ForcePreopenConsultGuard::forced();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spend.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let entries = [preopen_test_entry(path.as_os_str().as_bytes(), 0x1000)];
    let map_index = MapIndex::new(&entries).unwrap();
    let group: Vec<&MapEntry> = entries.iter().collect();
    let view = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 999,
    };
    let mut budget = CaptureWorkBudget::with_work_ceiling(0);
    assert!(
        matches!(
            preopen_consult(
                &view,
                key,
                &group,
                &map_index,
                &path,
                &mut budget,
                true,
                true
            ),
            PreopenConsult::Skip
        ),
        "a budget-refused lookup keeps the full path"
    );
}

/// A TTL-expired entry misses through the retained lookup (not just
/// the pure freshness predicate): the second budget re-proves
/// instead of serving old facts past a slow underlay. Removing the
/// freshness check would hit here.
#[test]
fn preopen_facts_lookup_misses_after_ttl_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ttl.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let reading = scopekit_identity::file::reading::read_path(&path).unwrap();
    let key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &reading,
    );
    let facts = elf_export_facts(ElfAbi::Lp64, Vec::new());
    let mut budget = CaptureWorkBudget::default();
    let stored_ns = 1_000u64;
    let lifetime = file_facts_lifetime_ns(key.stamp.dev(), key.maps_inode);
    assert!(
        budget.note_preopen_facts(
            key,
            PreopenEntry {
                facts: facts.clone(),
                stored_ns,
            },
        ),
        "the entry stores"
    );
    assert_eq!(
        budget.preopen_facts_for(&key, stored_ns + lifetime),
        Some(facts.clone()),
        "the last instant of its lifetime still hits"
    );
    assert_eq!(
        budget.preopen_facts_for(&key, stored_ns + lifetime + 1),
        None,
        "an expired entry misses and re-proves"
    );
}

/// The pre-open store gate pins each clause: a Miss key plus a
/// proven guard plus a readable clock stores; a missing key, an
/// unproven overlay, or a failed clock never stores. Dropping the
/// Proven clause would store unproven facts.
#[test]
fn preopen_should_store_pins_key_proven_and_clock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.so");
    std::fs::write(&path, b"fake library bytes").unwrap();
    let reading = scopekit_identity::file::reading::read_path(&path).unwrap();
    let key = PreopenFileKey::for_target(
        crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        Device { major: 8, minor: 1 },
        3,
        &reading,
    );
    assert_eq!(
        preopen_should_store(Some(key), GuardOutcome::Proven, Some(1000)),
        Some((key, 1000)),
        "a proven miss with a clock stores"
    );
    assert_eq!(
        preopen_should_store(None, GuardOutcome::Proven, Some(1000)),
        None,
        "no key never stores"
    );
    assert_eq!(
        preopen_should_store(
            Some(key),
            GuardOutcome::UnprovenOverlay { range: (0, 1) },
            Some(1000)
        ),
        None,
        "an unproven overlay never stores"
    );
    assert_eq!(
        preopen_should_store(Some(key), GuardOutcome::Proven, None),
        None,
        "a failed clock never stores"
    );
}

/// A live entry that a later member has not reached yet must survive
/// the earlier member's insertions. Reclamation that only looks at the
/// current pass evicts the low-sorting live entry on every pass once
/// churn entries fill the carried map.
#[test]
fn inventory_carried_cold_entries_are_reclaimed_before_a_live_entry() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(7, pin, None),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);
    // The live entry sorts below every other key, so reclamation that
    // ignores the previous pass's use picks it first.
    let live = key(1);
    let fixed = key(2);

    let mut carried = RetainedFileFacts::default();
    for pass in 0..8u64 {
        let mut budget =
            CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
        let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
        let scan = budget.checkpoint(window.clone()).unwrap();
        // Member A walks its stable file and then a fresh churn file;
        // member B's live entry sorts lower and is still untouched.
        assert!(budget.note_elf_export_facts(fixed, facts.clone()));
        assert!(budget.note_elf_export_facts(key(10 + pass), facts.clone()));
        if pass == 0 {
            assert!(budget.note_elf_export_facts(live, facts.clone()));
        } else {
            assert_eq!(
                budget.elf_export_facts_for(&live),
                Some(facts.clone()),
                "a live carried entry must survive earlier insertions on pass {pass}"
            );
        }
        budget.finish_scan(scan).unwrap();
        budget.finish_window(window).unwrap();
        carried = budget.take_retained_file_facts();
    }
}

/// A refused byte-ceiling insertion never evicts a carried entry: the
/// untouched entries in the map cannot free enough to fit, so the pass
/// keeps what it already has instead of losing one for nothing.
#[test]
fn inventory_refused_byte_ceiling_insertion_keeps_carried_entries() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(7, pin, None),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let small_bytes = export_cache_bytes(&key(0), &facts);
    let limits = || tight_export_limits(small_bytes * 3);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    assert!(first.note_elf_export_facts(key(0), facts.clone()));
    assert!(first.note_elf_export_facts(key(1), facts.clone()));
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(carried.counts().export, 2);

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    // Touch the first carried entry; the other stays untouched.
    assert_eq!(second.elf_export_facts_for(&key(0)), Some(facts.clone()));
    let huge = ElfExportFacts {
        exports: (0..20_000u64)
            .map(|index| (format!("bulk_symbol_{index:06}"), index))
            .collect(),
        ..facts.clone()
    };
    assert!(
        !second.note_elf_export_facts(key(9), huge),
        "a value that cannot fit even after evicting every untouched entry is refused"
    );
    assert_eq!(
        second.retained_counts().exports,
        2,
        "a refused insertion leaves the carried entries intact"
    );
    assert_eq!(second.elf_export_facts_for(&key(1)), Some(facts.clone()));
    assert_eq!(second.elf_export_facts_for(&key(0)), Some(facts));
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "a refusal changes no retained bytes"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// A byte-ceiling insertion evicts in a loop until it fits: one
/// untouched entry may free less than the shortfall, and the retained
/// map must not keep refusing while more reclaimable entries remain.
#[test]
fn inventory_byte_ceiling_evicts_until_the_insertion_fits() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(7, pin, None),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let small_bytes = export_cache_bytes(&key(0), &facts);
    let medium = ElfExportFacts {
        exports: (0..40u64)
            .map(|index| (format!("medium_symbol_{index:02}"), index))
            .collect(),
        ..facts.clone()
    };
    let medium_bytes = export_cache_bytes(&key(0), &medium);
    assert!(
        medium_bytes >= 2 * small_bytes,
        "the medium value must need two small entries' worth of room"
    );
    let byte_limit = small_bytes + medium_bytes;
    let limits = || tight_export_limits(byte_limit);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    for inode in 1..=3u64 {
        assert!(first.note_elf_export_facts(key(inode), facts.clone()));
    }
    assert_eq!(first.retained_counts().bytes, 3 * small_bytes);
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(carried.counts().export, 3);

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert!(
        second.note_elf_export_facts(key(9), medium.clone()),
        "reclamation keeps evicting until the insertion fits"
    );
    let snapshot = second.retained_counts();
    let (exports, bytes) = (snapshot.exports, snapshot.bytes);
    assert_eq!(exports, 2, "two small entries made room for the medium one");
    assert!(bytes <= byte_limit);
    assert_eq!(bytes, second.retained_file_bytes_recount());
    assert_eq!(second.elf_export_facts_for(&key(3)), Some(facts));
    assert_eq!(second.elf_export_facts_for(&key(9)), Some(medium));
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// One cursor key plus an empty-fingerprint cursor for cursor-table
/// twins: `complete` and `seq` as given.
fn decode_cursor_for_test(
    pid: u32,
    start_time: u64,
    inode: u64,
    complete: bool,
    seq: u64,
) -> (DecodeCursorKey, DecodeCursor) {
    let file = File::open("/bin/sh").unwrap();
    let key = DecodeCursorKey {
        pid,
        start_time,
        file: InspectedFileKey {
            device: Device { major: 8, minor: 1 },
            inode,
            stamp: scopekit_identity::Stamp::joined(7, pin_of(&file).unwrap(), None),
        },
        exec: None,
    };
    let cursor = DecodeCursor {
        fingerprint: Vec::new(),
        tables: SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        interfaces: SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        relocations_refused: false,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete,
        validated: complete,
        seq,
    };
    (key, cursor)
}

/// The in-progress gap wording is pinned exactly (done/total plus
/// decoded tables): the per-pass view names it while unfinished.
#[test]
fn scan_in_progress_reason_pins_done_total_wording() {
    assert_eq!(
        scan_in_progress_reason(2, 5, 7),
        "scan in progress: 2 of 5 objects finished (7 tables decoded so far); \
             the next pass resumes where this one stopped"
    );
    assert_eq!(SCAN_IN_PROGRESS_SUBJECT, "scan_in_progress");
}

/// End-of-view continuation naming: while the view holds
/// unfinished cursors, genuine pass-budget stops (the exact bare
/// wordings and the exact producer-owned refusal wrappings) drop
/// and the in-progress gap names the continuation; without
/// unfinished cursors — none, another view's, or only completed —
/// every gap stays verbatim, so a stall keeps its exact raw wording.
/// A no-table diagnosis whose module path contains the ceiling
/// sentence, and any other non-producer wrapping of a stop
/// sentence, is producer-unrelated text, never a raw stop: both
/// stay verbatim even while unfinished.
#[test]
fn continued_view_gap_drops_raw_stops_only_while_unfinished() {
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky = no_table_found_reason(&tricky_path, false);
    let wrapped_work = format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {WORK_CEILING_REASON}");
    let wrapped_collection = format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: {COLLECTION_STOP_REASON}");
    let generic_wrapping = format!("prefix: {WORK_CEILING_REASON}");
    let skips = || {
        vec![
            Skipped {
                subject: "m".into(),
                reason: WORK_CEILING_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: wrapped_work.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: COLLECTION_STOP_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: wrapped_collection.clone(),
            },
            Skipped {
                subject: tricky_path.clone(),
                reason: tricky.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: generic_wrapping.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: "unrelated refusal".into(),
            },
        ]
    };
    // Unfinished cursor in this view: raw stops drop, gap named.
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(7, 9, 11, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let mut skipped = skips();
    let gap = continued_view_gap(&mut skipped, &budget, 7, Some(9))
        .expect("an unfinished view names its continuation");
    assert_eq!(gap.0, SCAN_IN_PROGRESS_SUBJECT);
    assert_eq!(
        skipped
            .iter()
            .map(|skip| skip.reason.as_str())
            .collect::<Vec<_>>(),
        vec![
            tricky.as_str(),
            generic_wrapping.as_str(),
            "unrelated refusal"
        ],
        "genuine stops drop while unfinished, unrelated text stays"
    );
    // Negative: no cursors, everything stays verbatim.
    let bare = CaptureWorkBudget::default();
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &bare, 7, Some(9)), None);
    assert_eq!(skipped.len(), 7, "a stall keeps its exact raw wording");
    // Negative: unfinished cursors in another view do not filter.
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &budget, 8, Some(9)), None);
    assert_eq!(skipped.len(), 7);
    // Negative: only completed cursors do not filter.
    let mut done =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(7, 9, 11, true, 0);
    assert!(done.record_decode_cursor(key, cursor));
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &done, 7, Some(9)), None);
    assert_eq!(skipped.len(), 7);
}

/// Stop-provenance table (finding 2, narrowed by ruling 17:58):
/// the exact bare sentence and the producer-owned scan-refusal
/// wrappings classify work and collection stops only; the pin-time
/// mount-table wrapper additionally classifies deadline and I/O
/// stops. Another process's wrapped stop, a pathname containing the
/// sentence and unrelated text never classify. The presentation
/// fold still matches work stops only.
#[test]
fn scan_stop_kind_names_every_healable_stop_shape() {
    // (stop, kind, bare/refusal shapes classify it)
    let kinds = [
        (WORK_CEILING_REASON, ScanStopKind::WorkCeiling, true),
        (COLLECTION_STOP_REASON, ScanStopKind::CollectionStop, true),
        (SCAN_DEADLINE_REASON, ScanStopKind::Deadline, false),
        (IO_CEILING_REASON, ScanStopKind::IoCeiling, false),
    ];
    for (stop, kind, bare) in kinds {
        assert_eq!(
            scan_stop_kind(stop, None),
            bare.then_some(kind),
            "bare [{stop}] classifies work/collection only"
        );
        assert_eq!(
            scan_stop_kind(stop, Some(7)),
            bare.then_some(kind),
            "a bare stop ignores pid"
        );
        for prefix in [
            INITIAL_MAPS_UNAVAILABLE_REASON,
            FINAL_MAPS_UNAVAILABLE_REASON,
            SCAN_GENERATION_CHANGED_REASON,
        ] {
            let wrapped = format!("{prefix}: {stop}");
            assert_eq!(
                scan_stop_kind(&wrapped, None),
                bare.then_some(kind),
                "refusal [{wrapped}] classifies work/collection only"
            );
        }
        let tabled = mount_table_read_reason(7, stop);
        assert_eq!(
            scan_stop_kind(&tabled, Some(7)),
            Some(kind),
            "own mount-table [{tabled}]"
        );
        assert_eq!(
            scan_stop_kind(&tabled, None),
            Some(kind),
            "unpid mount-table [{tabled}]"
        );
        assert_eq!(
            scan_stop_kind(&tabled, Some(8)),
            None,
            "another pid's stop is not this member's"
        );
    }
    let tricky_path = format!("/tmp/evil/{WORK_CEILING_REASON}/libprovider.so");
    let tricky = no_table_found_reason(&tricky_path, false);
    assert_eq!(
        scan_stop_kind(&tricky, None),
        None,
        "a pathname containing the sentence never classifies"
    );
    assert_eq!(
        scan_stop_kind(&format!("prefix: {WORK_CEILING_REASON}"), None),
        None,
        "a generic wrapping never classifies"
    );
    assert_eq!(
        scan_stop_kind("unrelated refusal", None),
        None,
        "a non-stop never classifies"
    );
    assert_eq!(
        scan_stop_kind(SCAN_CLOCK_REASON, None),
        None,
        "clock stays unrecognized"
    );
    assert_eq!(
        scan_stop_kind(TABLE_WINDOW_CEILING_REASON, None),
        None,
        "decode windows stay unrecognized"
    );
    assert!(
        is_work_ceiling_stop(WORK_CEILING_REASON),
        "work still folds"
    );
    assert!(
        !is_work_ceiling_stop(SCAN_DEADLINE_REASON),
        "deadline never folds"
    );
    assert!(!is_work_ceiling_stop(IO_CEILING_REASON), "I/O never folds");
}

/// Continuation twin (finding 2, narrowed by ruling 17:58): while
/// the view holds unfinished cursors, deadline and I/O stops in this
/// member's mount-table wrapper drop like work stops and the
/// in-progress gap names the continuation; bare deadline and I/O
/// stops, another member's wrapped stop and unrelated text stay
/// verbatim.
#[test]
fn continued_view_gap_drops_deadline_and_io_stops_while_unfinished() {
    let foreign = mount_table_read_reason(8, IO_CEILING_REASON);
    let skips = || {
        vec![
            Skipped {
                subject: "m".into(),
                reason: SCAN_DEADLINE_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: IO_CEILING_REASON.into(),
            },
            Skipped {
                subject: "m".into(),
                reason: mount_table_read_reason(7, SCAN_DEADLINE_REASON),
            },
            Skipped {
                subject: "m".into(),
                reason: mount_table_read_reason(7, IO_CEILING_REASON),
            },
            Skipped {
                subject: "m".into(),
                reason: foreign.clone(),
            },
            Skipped {
                subject: "m".into(),
                reason: "unrelated refusal".into(),
            },
        ]
    };
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(7, 9, 11, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let mut skipped = skips();
    let gap = continued_view_gap(&mut skipped, &budget, 7, Some(9))
        .expect("an unfinished view names its continuation");
    assert_eq!(gap.0, SCAN_IN_PROGRESS_SUBJECT);
    assert_eq!(
        skipped
            .iter()
            .map(|skip| skip.reason.as_str())
            .collect::<Vec<_>>(),
        vec![
            SCAN_DEADLINE_REASON,
            IO_CEILING_REASON,
            foreign.as_str(),
            "unrelated refusal"
        ],
        "wrapped healable stops drop while unfinished; bare, foreign and unrelated stay"
    );
    let bare = CaptureWorkBudget::default();
    let mut skipped = skips();
    assert_eq!(continued_view_gap(&mut skipped, &bare, 7, Some(9)), None);
    assert_eq!(skipped.len(), 6, "a stall keeps its exact raw wording");
}

/// Cursor reclamation under a tight byte ceiling: dead generations
/// go first, then the oldest completed cursor; a live unfinished
/// cursor is never evicted, and a refusal keeps the old cursor.
/// A completed sweep the cursor cache refuses still covers its
/// layout: an admitted object completes under byte pressure (the
/// completed cursor alone exceeds the retained ceiling), restarts on
/// the same identity and layout behind its old partial frontier, and
/// once the independent cursor freezes, the climb through finished
/// ground earns no resumed pass. The control restarts a
/// never-completed object and its genuine rise still earns one.
#[test]
fn cache_refused_completion_still_covers_its_layout() {
    let unit = {
        let (key, cursor) = decode_cursor_for_test(1, 2, 3, false, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let limits = || tight_export_limits(unit * 4);
    let at = |pid: u32, inode: u64, word: u64, complete: bool| {
        let (key, mut cursor) = decode_cursor_for_test(pid, 9, inode, complete, 0);
        cursor.tables = SweepFrontier { snapshot: 0, word };
        if complete {
            // Larger than the whole retained ceiling: refused.
            cursor.anchors = Some(
                (0..4096u64)
                    .map(|address| (address, vec![0usize; 4]))
                    .collect(),
            );
            assert!(decode_cursor_bytes(&key, &cursor) > unit * 4);
        }
        (key, cursor)
    };
    for (target, completes, expect) in [(21u64, true, false), (22u64, false, true)] {
        let mut facts = RetainedFileFacts::default();
        let mut pass = |records: Vec<(DecodeCursorKey, DecodeCursor)>| {
            let mut budget = CaptureWorkBudget::for_inventory(limits())
                .with_retained_file_facts(std::mem::take(&mut facts));
            for (key, cursor) in records {
                let _ = budget.record_decode_cursor(key, cursor);
            }
            facts = budget.take_retained_file_facts();
            facts.resume_observation().raised
        };
        let _ = pass(vec![at(7, 11, 100, false), at(8, 21, 10, false)]);
        let mut second = vec![at(7, 11, 101, false)];
        if completes {
            second.push(at(8, target, 10, true));
        }
        assert!(pass(second), "the independent cursor rose");
        assert!(pass(vec![at(7, 11, 102, false), at(8, target, 5, false)]));
        assert_eq!(
            pass(vec![at(7, 11, 102, false), at(8, target, 20, false)]),
            expect,
            "only genuine progress earns a pass (target {target})"
        );
    }
}

/// A resumable cursor key's executable read waits for the pass: a
/// stopped pass refuses it with no procfs read; a running pass reads
/// once.
#[test]
fn resume_exec_read_is_refused_once_the_pass_stops() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let mut reads = 0;
    assert_eq!(
        resume_view_exec(
            &mut budget,
            |admit| admit().then_some(Life::Runs),
            |admit| {
                if !admit() {
                    return None;
                }
                reads += 1;
                Some(LinkRead::Target(b"/bin/sh".to_vec()))
            }
        ),
        Some(Some(b"/bin/sh".to_vec()))
    );
    assert_eq!(reads, 1);
    budget.pass_owner().set_scan_stop(WORK_CEILING_REASON);
    let mut reads = 0;
    assert_eq!(
        resume_view_exec(
            &mut budget,
            |admit| admit().then_some(Life::Runs),
            |admit| {
                if !admit() {
                    return None;
                }
                reads += 1;
                Some(LinkRead::Unknown)
            }
        ),
        None,
        "a stopped pass refuses the read"
    );
    assert_eq!(reads, 0, "no procfs read after the stop");
}

/// A resume-armed budget whose shared collection work admits exactly
/// `credits` units; the counter reports the units admitted so far.
fn credited_resume_budget(
    credits: u64,
) -> (
    CaptureWorkBudget,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let admitted = std::sync::Arc::new(AtomicU64::new(0));
    let counted = admitted.clone();
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    budget.set_collection_work(CollectionWork::new(move |units| {
        let spent = counted.load(Ordering::SeqCst);
        if spent.saturating_add(units) > credits {
            return false;
        }
        counted.store(spent + units, Ordering::SeqCst);
        true
    }));
    (budget, admitted)
}
