
#[test]
fn scan_skip_truncation_classifier_marks_only_verified_absence_benign() {
    let mut budget = CaptureWorkBudget::default();
    let table_reason = budget.table_exhaustion_reason().unwrap();
    let interface_reason = budget.interface_exhaustion_reason().unwrap();
    let undecoded_reason = undecoded_file_reason(&budget);
    let unfinished_reason = unfinished_tables_reason();
    let truncating = [
        IO_CEILING_REASON,
        unfinished_reason.as_str(),
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        SCAN_CLOCK_REASON,
        MAPS_CEILING_REASON,
        MAPS_ENTRY_CEILING_REASON,
        MOUNTINFO_CEILING_REASON,
        MOUNTINFO_ENTRY_CEILING_REASON,
        table_reason.as_str(),
        interface_reason.as_str(),
        undecoded_reason.as_str(),
        "too_large (123 bytes; per-object cap is 456)",
        MAPPING_CHANGED_REASON,
        "memory scan refused: final mapping validation unavailable: gone",
        "memory scan refused: initial mapping validation unavailable: gone",
        "memory scan refused: process generation changed during acquisition: gone",
        "file changed while it was being scanned - retry",
        "partial snapshot of one data mapping: read 3 of 9 bytes: the read failed: gone",
        // Owner rule 2026-11-09 (data-always): a deleted mapping may
        // still carry executable code, so it truncates — never
        // verified absence.
        "deleted mapping",
        REPLACED_PROVIDER_REASON,
        // Owner-approved 2026-09-27: F-14's version skip is retired, so
        // its constant is gone; fail-closed coverage stays via the
        // unknown-reason entry below.
        "some future reason",
    ];
    for reason in truncating {
        assert!(
            scan_skip_truncates(reason),
            "{reason:?} must truncate the scan it came from"
        );
    }
    let plain = no_table_found_reason("/opt/p11.so", false);
    let hinted = no_table_found_reason("/opt/p11.so", true);
    let benign = [
        plain.as_str(),
        hinted.as_str(),
        crate::discovery::scan::HINT_NOT_MAPPED_REASON,
        "no absolute pathname in /proc/<pid>/maps",
        "ambiguous \\012 pathname",
        "non-UTF-8 pathname",
    ];
    for reason in benign {
        assert!(
            !scan_skip_truncates(reason),
            "{reason:?} is verified absence, not truncation"
        );
    }
}

/// The replaced-file reason stays neutral: the scan skipped before it
/// opened the file, so it must not claim the mapping is (or is not) a
/// provider. Pinned byte-exactly; renderers match this text.
#[test]
fn replaced_provider_reason_stays_neutral_and_truncating() {
    assert_eq!(
        REPLACED_PROVIDER_REASON,
        "replaced on disk while running; not examined, calls not counted"
    );
    assert!(
        scan_skip_truncates(REPLACED_PROVIDER_REASON),
        "the neutral wording must still truncate coverage"
    );
}

/// Scripted maps for the `--module`-names-a-replaced-copy shape: one
/// executable group rendering `<hint> (deleted)`. Memory reads stay
/// off; the flag is about the mapping pass, not `/proc/<pid>/mem`.
struct DeletedHintFixture {
    maps: Vec<u8>,
}

struct DeletedHintMemory;

impl ScanMemory for DeletedHintMemory {
    fn read_memory_at(&self, _bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        Err(std::io::Error::other("memory not scripted"))
    }
}

impl ScanIo for DeletedHintFixture {
    type Memory = DeletedHintMemory;

    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
    }

    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<DeletedHintMemory> {
        Err(std::io::Error::other("mem not scripted"))
    }

    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

/// A `--module` hint naming the replaced copy matches its still-mapped
/// `<path> (deleted)` group: the scan names the replaced-file gap and
/// never reports the hint as not mapped. The group is
/// still never opened or attached.
#[test]
fn module_hint_naming_a_replaced_copy_names_the_gap_not_a_miss() {
    let dir = tempfile::tempdir().unwrap();
    let hint = dir.path().join("libtok.so");
    std::fs::write(&hint, b"provider bytes").unwrap();
    let maps = format!(
        "7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 {} (deleted)\n",
        hint.display()
    );
    let mut fixture = DeletedHintFixture {
        maps: maps.into_bytes(),
    };
    let view = ProcessView::open(ProcessViewId::for_test(502), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let (outcome, _, hints_examined, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&hint),
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut budget,
        &mut fixture,
        false,
    )
    .expect("the scan must complete, not error");
    assert!(hints_examined, "the scan reached the hint loop");
    assert!(
        outcome.modules().is_empty(),
        "a replaced copy is never attached, got {:?}",
        outcome.modules()
    );
    let reasons: Vec<(&str, &str)> = outcome
        .skipped()
        .iter()
        .map(|skip| (skip.subject.as_str(), skip.reason.as_str()))
        .collect();
    assert!(
        reasons
            .iter()
            .any(|(subject, reason)| subject.ends_with(" (deleted)")
                && *reason == REPLACED_PROVIDER_REASON),
        "the hint names the replaced-file gap, got {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|(_, reason)| *reason == HINT_NOT_MAPPED_REASON),
        "the replaced copy is mapped, never missed, got {reasons:?}"
    );
}

/// Non-UTF-8 twin of the replaced-copy hint match: `mapped_path`
/// classifies `\012`-free paths ending in ` (deleted)` as a deleted
/// mapping before the UTF-8 check, so the stripped comparison must run
/// in the OsStr/bytes domain — never through `str` — or the hint is
/// misreported as not mapped.
#[test]
fn non_utf8_hint_naming_a_replaced_copy_names_the_gap_not_a_miss() {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let dir = tempfile::tempdir().unwrap();
    let hint = dir
        .path()
        .join(std::ffi::OsString::from_vec(b"libtok\xff.so".to_vec()));
    std::fs::write(&hint, b"provider bytes").unwrap();
    let mut maps = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 4242 ".to_vec();
    maps.extend_from_slice(hint.as_os_str().as_bytes());
    maps.extend_from_slice(b" (deleted)\n");
    let mut fixture = DeletedHintFixture { maps };
    let view = ProcessView::open(ProcessViewId::for_test(502), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let (outcome, _, hints_examined, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&hint),
            hooks: &HookRegistry::builtin(),
        },
        &view,
        &mut budget,
        &mut fixture,
        false,
    )
    .expect("the scan must complete, not error");
    assert!(hints_examined, "the scan reached the hint loop");
    assert!(
        outcome.modules().is_empty(),
        "a replaced copy is never attached, got {:?}",
        outcome.modules()
    );
    let reasons: Vec<(&str, &str)> = outcome
        .skipped()
        .iter()
        .map(|skip| (skip.subject.as_str(), skip.reason.as_str()))
        .collect();
    assert!(
        reasons
            .iter()
            .any(|(subject, reason)| subject.ends_with(" (deleted)")
                && *reason == REPLACED_PROVIDER_REASON),
        "the hint names the replaced-file gap, got {reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|(_, reason)| *reason == HINT_NOT_MAPPED_REASON),
        "the replaced copy is mapped, never missed, got {reasons:?}"
    );
}

// Owner-approved 2026-09-27: `unsupported_version_of` and its matrix
// test are retired with F-14's version skip — future minors walk now,
// so there is no version refusal to classify. The version matrix lives
// on as `future_minor_version_words_walk_the_known_prefix` above.

// Owner-approved 2026-09-27: F-14's version skip is retired. Future
// minors now walk as known prefixes (see the tests below), so a
// version-shaped word that decodes nothing is data, not a refused
// table — the sweep stays silent and the render vocabulary keeps the
// legacy reason only so old captures still validate.
#[test]
fn short_future_minor_word_is_data_not_a_refused_table() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 64];
    snapshot[..8].copy_from_slice(&0x2902u64.to_ne_bytes());
    snapshot[16..24].copy_from_slice(&0x2902u64.to_ne_bytes());
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert!(tables.is_empty(), "64 bytes cannot hold a 68-slot table");
    assert!(
        skipped.is_empty(),
        "no version skip is emitted: {skipped:?}"
    );
    // The public mapping still renders the legacy reason, finite
    // vocabulary: old captures validate unchanged.
    let out = crate::render::capture_skipped_out(&Skipped {
        subject: "discovery subject".into(),
        reason: "unsupported function-table version; the scanner does not walk this layout".into(),
    });
    assert_eq!(
        out.reason,
        "unsupported function-table version; the scanner does not walk this layout"
    );
}

// Owner-approved 2026-09-27: the scanner follows the same versioning
// rule as the helper/manifest path — any minor of a known major (2.x,
// 3.x) walks, newer minors as the known prefix; only a new major
// refuses. `tables_for` bounds every minor to its known prefix (68 /
// 104 slots), so no upper minor bound is needed here.
#[test]
fn future_minor_version_words_walk_the_known_prefix() {
    for (word, version, slots) in [
        (0x2902u64, (2u8, 41u8), 68usize),
        (0xff02, (2, 255), 68),
        (0x0303, (3, 3), 104),
        (0x0903, (3, 9), 104),
        (0xff03, (3, 255), 104),
    ] {
        let (decoded, spans, walk) = spans_for(word).expect("future minor walks");
        assert_eq!((decoded, walk), (version, "known_prefix"), "{word:#x}");
        assert_eq!(
            spans.iter().map(|span| span.fields().len()).sum::<usize>(),
            slots,
            "{version:?} walks its known-prefix slot count"
        );
    }
    // A new major stays refused: unknown layout, walk nothing.
    for word in [
        0x0004u64,
        0x0204,
        0x0304,
        0x0000,
        0xffff,
        0x1_0000,
        u64::MAX,
    ] {
        assert!(spans_for(word).is_none(), "{word:#x} must not be a table");
    }
}

// Owner-approved 2026-09-27: a complete future-minor table decodes and
// attaches as its known prefix — the [3,9] interface table as the
// 104-slot 3.2 layout, the [2,41] legacy table as the 68-slot layout —
// with no version skip.
#[test]
fn future_minor_tables_decode_as_known_prefix_without_a_version_skip() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    for (word, version, slots) in [(0x0903u64, (3u8, 9u8), 104usize), (0x2902, (2, 41), 68)] {
        let mut snapshot = vec![0u8; 8 + slots * 8];
        snapshot[..8].copy_from_slice(&word.to_ne_bytes());
        for slot in 0..slots {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
        let mut budget = CaptureWorkBudget::default();
        let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
        assert_eq!(tables.len(), 1, "{version:?}: one table");
        assert_eq!(tables[0].version, version);
        assert_eq!(tables[0].walk, "known_prefix");
        assert_eq!(
            tables[0].entries.len() + tables[0].null_entries.len(),
            slots,
            "{version:?}: the known-prefix slots"
        );
        assert!(
            skipped
                .iter()
                .all(|reason| !reason.contains("unsupported function-table")),
            "{version:?}: no version skip: {skipped:?}"
        );
    }
}

// Owner-approved 2026-09-27: a new major ([4,0]) is refused — and the
// refusal is silent at the scan gate, exactly like the manifest path's
// `TableSet::Refuse` (empty walk, no skip): a version-shaped word for
// an unknown layout is data, not a table.
#[test]
fn new_major_version_word_is_refused_without_a_skip() {
    assert!(spans_for(0x0004).is_none());
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 64];
    snapshot[..8].copy_from_slice(&0x0004u64.to_ne_bytes());
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert!(tables.is_empty());
    assert!(
        skipped.is_empty(),
        "a refused major leaves no skip: {skipped:?}"
    );
}

fn inventory_limits(
    window_io: u64,
    window_work: u64,
    decoded_tables: usize,
    decoded_entries: usize,
    interfaces: usize,
    retained_tables: usize,
) -> InventoryDiscoveryLimits {
    InventoryDiscoveryLimits::new(
        window_io,
        InventoryWindowLimits::new(
            window_io,
            window_work,
            decoded_tables,
            decoded_entries,
            interfaces,
        )
        .unwrap(),
        InventoryRetainedLimits::new(
            retained_tables,
            retained_tables,
            retained_tables,
            4,
            4,
            64 * 1024,
        )
        .unwrap(),
    )
    .unwrap()
}

/// Inventory limits with the usual four-entry file caches but a chosen
/// accounted-byte ceiling, for carried-cache byte-edge tests.
fn tight_export_limits(cache_bytes: u64) -> InventoryDiscoveryLimits {
    InventoryDiscoveryLimits::new(
        8 << 20,
        InventoryWindowLimits::new(8 << 20, 1 << 20, 4096, 32768, 4096).unwrap(),
        InventoryRetainedLimits::new(512, 512, 512, 4, 4, cache_bytes).unwrap(),
    )
    .unwrap()
}

fn table_identity(index: u64) -> TableIdentity {
    TableIdentity {
        device: Device { major: 8, minor: 1 },
        inode: index + 1,
        file_offset: index * 8,
        version_word: 0x2802,
        usable: 68,
    }
}

#[test]
fn inventory_limits_are_checked_and_detailed_legacy_stays_the_default() {
    assert!(InventoryWindowLimits::new(0, 1, 1, 1, 1).is_err());
    assert!(InventoryWindowLimits::new(1, 0, 1, 1, 1).is_err());
    assert!(InventoryRetainedLimits::new(0, 1, 1, 1, 1, 1).is_err());
    let window = InventoryWindowLimits::new(8, 1, 1, 1, 1).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 1, 1, 1, 1).unwrap();
    assert!(InventoryDiscoveryLimits::new(0, window, retained).is_err());
    assert!(InventoryDiscoveryLimits::new(9, window, retained).is_err());

    let mut detailed = CaptureWorkBudget::default();
    assert_eq!(detailed.policy(), DiscoveryPolicy::DetailedLegacy);
    for _ in 0..MAX_TABLE_CANDIDATES {
        assert!(detailed.admit_table(1));
    }
    assert!(!detailed.admit_table(1));
    assert!(
        detailed.begin_window(WindowId::new(1), 10).is_err(),
        "DetailedLegacy does not silently opt into renewable inventory work"
    );
}

#[test]
fn inventory_windows_renew_work_io_and_decode_but_keep_evidence_and_keys() {
    let limits = inventory_limits(4, 2, 1, 68, 1, 4);
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    assert!(budget.remaining_window_io().is_err());
    assert!(!budget.charge(1), "inventory work needs an active window");

    let first = budget.begin_window(WindowId::new(1), 100).unwrap();
    let first_scan = budget.checkpoint(first.clone()).unwrap();
    assert!(budget.charge(1));
    assert!(budget.admit_decoded_table(68));
    let identity = table_identity(1);
    assert!(budget.note_table_admitted(identity));
    assert!(budget.charge(1));
    assert!(!budget.charge(1));
    // Owner-approved 2026-09-27: F-14's version-refusal counter is
    // retired with the skip (future minors walk now); stickiness of
    // prior loss stays covered by the work-units assertion below.
    budget.finish_scan(first_scan).unwrap();
    let first_receipt = budget.finish_window(first.clone()).unwrap();
    assert_eq!(first_receipt.work_units(), 2);
    assert_eq!(first_receipt.stop_reason(), Some(WORK_CEILING_REASON));
    assert_eq!(budget.retained_counts().tables, 1);
    assert!(
        budget.checkpoint(first.clone()).is_err(),
        "finished token is stale"
    );
    assert!(
        budget.begin_window(WindowId::new(1), 200).is_err(),
        "window IDs are monotonic"
    );

    let second = budget.begin_window(WindowId::new(2), 200).unwrap();
    let second_scan = budget.checkpoint(second.clone()).unwrap();
    assert!(budget.charge(1), "work allowance renews");
    assert!(budget.admit_decoded_table(68), "decode allowance renews");
    assert!(
        budget.note_table_admitted(identity),
        "a repeat remains valid"
    );
    assert!(budget.charge(1));
    assert_eq!(
        budget.retained_counts().tables,
        1,
        "repeat key does not grow retention"
    );
    assert_eq!(
        budget.work_units_count(),
        4,
        "lifetime work evidence is cumulative"
    );
    budget.finish_scan(second_scan).unwrap();
    budget.finish_window(second).unwrap();
}

#[test]
fn inventory_rejects_stale_missing_and_active_window_transitions() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(8, 8, 2, 136, 2, 4));
    assert!(budget.remaining_window_io().is_err());
    let first = budget.begin_window(WindowId::new(7), 100).unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    let stale = scan.clone();
    let finished = scan.clone();
    assert!(
        budget.checkpoint(first.clone()).is_err(),
        "one scan owns the window"
    );
    assert!(budget.begin_window(WindowId::new(8), 200).is_err());
    assert!(budget.finish_window(first.clone()).is_err());
    budget.finish_scan(scan).unwrap();
    let current = budget.checkpoint(first.clone()).unwrap();
    assert!(
        budget.finish_scan(stale).is_err(),
        "scan A cannot finish scan B in the same window"
    );
    assert!(
        budget.finish_window(first.clone()).is_err(),
        "failed stale completion leaves scan B active"
    );
    assert!(
        budget.begin_window(WindowId::new(8), 200).is_err(),
        "failed stale completion cannot authorize renewal"
    );
    budget.finish_scan(current).unwrap();
    budget.finish_window(first.clone()).unwrap();
    assert!(budget.finish_scan(finished).is_err());
    assert!(budget.checkpoint(first.clone()).is_err());
    assert!(budget.begin_window(WindowId::new(6), 300).is_err());
    assert!(
        !budget.note_table_admitted(table_identity(99)),
        "retained inventory state cannot change outside an owned scan"
    );
}

#[test]
fn inventory_tokens_are_bound_to_one_budget_domain() {
    let limits = inventory_limits(8, 8, 2, 136, 2, 4);
    let mut first_budget = CaptureWorkBudget::for_inventory(limits);
    let mut second_budget = CaptureWorkBudget::for_inventory(limits);
    let first = first_budget.begin_window(WindowId::new(1), 100).unwrap();
    let second = second_budget.begin_window(WindowId::new(1), 100).unwrap();

    assert!(
        second_budget.checkpoint(first.clone()).is_err(),
        "equal caller IDs do not transfer authority across budgets"
    );
    let scan = second_budget.checkpoint(second.clone()).unwrap();
    second_budget.finish_scan(scan).unwrap();
    second_budget.finish_window(second).unwrap();
    first_budget.finish_window(first).unwrap();
}

#[test]
fn inventory_scan_serial_overflow_refuses_without_creating_an_owner() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(8, 8, 2, 136, 2, 4));
    let window = budget.begin_window(WindowId::new(1), 100).unwrap();
    budget.set_next_scan_serial_for_test(u64::MAX);

    assert!(budget.checkpoint(window.clone()).is_err());
    assert!(
        budget.finish_window(window).is_ok(),
        "overflow must not install a phantom active scan"
    );
}

#[test]
fn inventory_window_deadline_survives_nested_deadline_clear() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(8, 8, 2, 136, 2, 4));
    let first = budget.begin_window(WindowId::new(1), 10).unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    budget.set_deadline(Some(5));
    assert_eq!(budget.check_deadline(Some(5)), Some(SCAN_DEADLINE_REASON));
    budget.set_deadline(None);
    assert_eq!(
        budget.stopped_reason(),
        Some(SCAN_DEADLINE_REASON),
        "clearing a nested deadline cannot clear the window stop"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(first).unwrap();

    let second = budget.begin_window(WindowId::new(2), 20).unwrap();
    let scan = budget.checkpoint(second.clone()).unwrap();
    budget.set_deadline(Some(30));
    assert_eq!(budget.check_deadline(Some(19)), None);
    assert_eq!(budget.check_deadline(Some(20)), Some(SCAN_DEADLINE_REASON));
    budget.finish_scan(scan).unwrap();
    budget.finish_window(second).unwrap();
}

#[test]
fn inventory_decoder_retains_513_candidates_and_charges_repeats_across_windows() {
    let table_len = 8 + 68 * 8;
    let table_end = 0x7000 + 514 * table_len as u64;
    let maps = parse_maps(
        format!(
            "1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
                 7000-{table_end:x} r--p 00001000 08:01 9 /lib/tables.so\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; table_len];
    snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
    for slot in 0..68 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
    }

    let limits = inventory_limits(8, 68, 1, 68, 1, 513);
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    for index in 0..513u64 {
        let token = budget
            .begin_window(WindowId::new(index + 1), u64::MAX)
            .unwrap();
        let scan = budget.checkpoint(token.clone()).unwrap();
        let address = 0x7000 + index * table_len as u64;
        assert!(
            decode_exact_table(
                &snapshot,
                address,
                LinuxLayout::Lp64,
                &map_index,
                &mut budget,
                None,
            )
            .unwrap()
            .is_some(),
            "candidate {index} passes the actual decoder"
        );
        budget.finish_scan(scan).unwrap();
        budget.finish_window(token).unwrap();
    }
    assert_eq!(budget.retained_counts().tables, 513);
    assert_eq!(budget.table_candidates_count(), 513);
    assert_eq!(budget.decoded_table_entries_count(), 513 * 68);
    assert_eq!(budget.work_units_count(), 513 * 68);
    assert_eq!(budget.refusal_counts(), (0, 0));

    let token = budget.begin_window(WindowId::new(514), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000,
            LinuxLayout::Lp64,
            &map_index,
            &mut budget,
            None,
        )
        .unwrap()
        .is_some(),
        "a repeat still traverses the actual decoder"
    );
    assert_eq!(budget.retained_counts().tables, 513);
    assert_eq!(budget.table_candidates_count(), 514);
    assert_eq!(budget.decoded_table_entries_count(), 514 * 68);
    assert_eq!(budget.work_units_count(), 514 * 68);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();

    let token = budget.begin_window(WindowId::new(515), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    assert!(
        decode_exact_table(
            &snapshot,
            0x7000 + 513 * table_len as u64,
            LinuxLayout::Lp64,
            &map_index,
            &mut budget,
            None,
        )
        .is_err(),
        "the configured retained-key limit refuses one decoded candidate over"
    );
    assert_eq!(budget.retained_counts().tables, 513);
    assert_eq!(budget.table_candidates_count(), 515);
    assert_eq!(budget.decoded_table_entries_count(), 515 * 68);
    assert_eq!(budget.work_units_count(), 515 * 68);
    assert_eq!(budget.refusal_counts(), (1, 0));
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_runtime_interface_and_cache_bounds_are_independent_and_exact() {
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let runtime = |view| RuntimeTableIdentity {
        view: ProcessViewId::for_test(view),
        address: 0x1000,
        version_word: 0x2802,
        usable: 68,
        content: u64::from(view),
    };
    assert!(budget.note_runtime_table_admitted(runtime(1)));
    assert!(!budget.note_runtime_table_admitted(runtime(2)));

    let interface = |flags| InterfaceIdentity {
        table: InterfaceTableKey::File(table_identity(1)),
        name: InterfaceNameKey::Null,
        flags,
    };
    assert!(budget.note_interface_admitted(interface(1)));
    assert!(!budget.note_interface_admitted(interface(2)));

    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(fd_dev, pin),
    };
    assert!(budget.note_inspected_file(key(1), inspected.clone()));
    assert!(!budget.note_inspected_file(key(2), inspected));

    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    assert!(budget.note_elf_export_facts(key(1), facts.clone()));
    assert!(!budget.note_elf_export_facts(key(2), facts));
    assert_eq!(budget.retained_counts().runtime_tables, 1);
    assert_eq!(budget.retained_counts().interfaces, 1);
    assert_eq!(budget.retained_counts().inspected, 1);
    assert_eq!(budget.retained_counts().exports, 1);

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
    let next = budget.begin_window(WindowId::new(2), u64::MAX).unwrap();
    assert!(budget.inspected_file(&key(1)).is_some());
    assert!(budget.elf_export_facts_for(&key(1)).is_some());
    budget.finish_window(next).unwrap();
}

/// Capture scans (DetailedLegacy) refuse inspection/export cache growth
/// past the capture entry ceilings: a long `--system` capture scanning
/// thousands of distinct files must not retain every file's facts
/// forever (pre-fix, all 4096 synthetic admissions below were kept).
#[test]
fn capture_file_caches_refuse_past_entry_ceilings() {
    let mut budget = CaptureWorkBudget::new(ScanLimits::default());
    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(fd_dev, pin),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    assert!(budget.note_inspected_file(key(0), inspected.clone()));
    assert!(budget.note_elf_export_facts(key(0), facts.clone()));
    for i in 1..4 * CAPTURE_INSPECTION_CACHE_ENTRIES {
        let inode = i as u64;
        budget.note_inspected_file(key(inode), inspected.clone());
        budget.note_elf_export_facts(key(inode), facts.clone());
    }
    let snapshot = budget.retained_counts();
    let (inspected_len, exports_len) = (snapshot.inspected, snapshot.exports);
    assert!(
        inspected_len <= CAPTURE_INSPECTION_CACHE_ENTRIES,
        "inspected cache grew past its ceiling: {inspected_len}"
    );
    assert!(
        exports_len <= CAPTURE_EXPORT_CACHE_ENTRIES,
        "export cache grew past its ceiling: {exports_len}"
    );
}

/// Capture scans refuse file-cache growth past the capture byte ceiling:
/// a run of huge export lists (tens of thousands of symbols, as in big
/// test binaries) must not retain tens of MiB each without bound.
#[test]
fn capture_file_caches_refuse_past_byte_ceiling() {
    let mut budget = CaptureWorkBudget::new(ScanLimits::default());
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(fd_dev, pin),
    };
    // ~1 MiB of export names per value: 200 values would retain ~200 MiB.
    let exports: Vec<(String, u64)> = (0..20_000u64)
        .map(|i| (format!("exported_symbol_{i:06}"), i))
        .collect();
    let facts = elf_export_facts(ElfAbi::Lp64, exports);
    for i in 0..200 {
        budget.note_elf_export_facts(key(i), facts.clone());
    }
    let snapshot = budget.retained_counts();
    let (exports_len, bytes) = (snapshot.exports, snapshot.bytes);
    assert!(
        bytes <= CAPTURE_RETAINED_CACHE_BYTES,
        "export cache bytes grew past the ceiling: {bytes}"
    );
    assert!(
        exports_len < 200,
        "export cache admitted every huge value: {exports_len}"
    );
}

/// Capture scans refuse loader-facts growth past the export entry
/// ceiling (the loader map shares it).
#[test]
fn capture_loader_cache_refuses_past_entry_ceiling() {
    let mut budget = CaptureWorkBudget::new(ScanLimits::default());
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let key = |device| scopekit_identity::Stamp::joined(device, pin);
    let facts = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    assert!(budget.note_loader_elf_facts(key(0), facts.clone()));
    for device in 1..4 * CAPTURE_EXPORT_CACHE_ENTRIES as u64 {
        budget.note_loader_elf_facts(key(device), facts.clone());
    }
    assert!(
        budget.loader_cache_len() <= CAPTURE_EXPORT_CACHE_ENTRIES,
        "loader cache grew past its ceiling: {}",
        budget.loader_cache_len()
    );
}

/// Two different files in two Btrfs subvolumes render the same maps
/// (device, inode) and the same whole Pin{ino,size,ctime} (39 of 40
/// host tries), differing only in the held fd's st_dev. Neither
/// inspection cache may hand one file's digest and exports to the
/// other.
#[test]
fn btrfs_equal_pin_twins_never_share_an_inspection() {
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let pin = pin_of(&file).unwrap();
    // Both twins render one maps key and one pin; only the held fd's
    // st_dev (the subvolume's anonymous device) tells them apart.
    let twin_a = InspectedFileKey {
        device: Device {
            major: 0,
            minor: 140,
        },
        inode: 257,
        stamp: scopekit_identity::Stamp::joined(82, pin),
    };
    let twin_b = InspectedFileKey {
        device: Device {
            major: 0,
            minor: 140,
        },
        inode: 257,
        stamp: scopekit_identity::Stamp::joined(97, pin),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    assert!(budget.note_inspected_file(twin_a, inspected));
    assert!(budget.note_elf_export_facts(twin_a, facts));
    assert_eq!(
        budget.inspected_file(&twin_b),
        None,
        "a different file with an equal maps key and pin must not reuse the cached inspection"
    );
    assert_eq!(
        budget.elf_export_facts_for(&twin_b),
        None,
        "a different file with an equal maps key and pin must not reuse the cached export facts"
    );

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}
