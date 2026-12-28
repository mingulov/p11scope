
/// Reclamation under pressure respects a set stop: the insertion is
/// refused without an unbounded probe run (fit-first inserts, which
/// need no probes, still record their resume points while stopped).
#[test]
fn cursor_reclamation_stops_when_the_pass_stops() {
    let cursor = |pid: u32, start: u64, inode: u64, complete: bool, seq: u64| {
        let (key, mut cursor) = decode_cursor_for_test(pid, start, inode, complete, seq);
        cursor.fingerprint = vec![
            MappingFingerprintEntry {
                start: 0,
                end: 0x1000,
                file_offset: 0,
                permissions: *b"rw-p",
            };
            16
        ];
        (key, cursor)
    };
    let one = {
        let (key, cursor) = cursor(1, 2, 3, true, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(one * 2 + one / 2))
        .with_retained_file_facts(RetainedFileFacts::default());
    let (first_key, first) = cursor(u32::MAX - 1, 1001, 21, false, 0);
    assert!(budget.record_decode_cursor(first_key.clone(), first));
    let (second_key, second) = cursor(u32::MAX - 2, 1002, 22, false, 1);
    assert!(budget.record_decode_cursor(second_key.clone(), second));
    // Stop the pass through its window work ceiling (a windowless
    // charge refuses without setting the sticky stop).
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let _scan = budget.checkpoint(window.clone()).unwrap();
    assert!(!budget.charge((1 << 20) + 1), "the pass is stopped");
    assert!(budget.stopped_reason().is_some());
    let probes_before = budget.decode_liveness_probes();
    let (third_key, third) = cursor(u32::MAX - 3, 1003, 23, false, 2);
    assert!(
        !budget.record_decode_cursor(third_key.clone(), third),
        "pressure admission refuses while the pass is stopped"
    );
    assert_eq!(
        budget.decode_liveness_probes(),
        probes_before,
        "no probe run starts past a set stop"
    );
    assert!(
        budget.decode_cursor(&first_key).is_some() && budget.decode_cursor(&second_key).is_some(),
        "a refused insertion keeps the carried cursors"
    );
}

/// The liveness probes of a reclamation are system calls of the resumed
/// scan: each is paid from the budget first, and a budget that runs out
/// refuses the insertion.
#[test]
fn cursor_reclamation_probes_issue_only_admitted_calls() {
    use scopekit_procfs::metered::syscall_test;
    use std::sync::atomic::{AtomicU64, Ordering};
    let one = {
        let (key, cursor) = decode_cursor_for_test(1, 2, 3, false, 0);
        decode_cursor_bytes(&key, &cursor)
    };
    let mut outcomes = [false; 2];
    for credits in 0..=12u64 {
        let mut budget = CaptureWorkBudget::for_inventory(tight_export_limits(one * 2 + one / 2))
            .with_retained_file_facts(RetainedFileFacts::default());
        // Two processes that are gone, so a paid probe frees their room.
        for (number, inode) in [(1, 21), (2, 22)] {
            let (key, cursor) =
                decode_cursor_for_test(u32::MAX - number, 1001, inode, false, inode);
            assert!(budget.record_decode_cursor(key, cursor));
        }
        let admitted = std::sync::Arc::new(AtomicU64::new(0));
        let counted = admitted.clone();
        budget.set_collection_work(CollectionWork::new(move |units| {
            let spent = counted.load(Ordering::SeqCst);
            if spent.saturating_add(units) > credits {
                return false;
            }
            counted.store(spent + units, Ordering::SeqCst);
            true
        }));
        let (key, cursor) = decode_cursor_for_test(u32::MAX - 3, 1003, 23, false, 23);
        let before = syscall_test::count();
        let stored = budget.record_decode_cursor(key, cursor);
        let calls = syscall_test::count() - before;
        let debits = admitted.load(Ordering::SeqCst);
        assert!(
            calls <= debits,
            "credits {credits}: {calls} native calls for {debits} debits"
        );
        outcomes[usize::from(stored)] = true;
    }
    assert_eq!(outcomes, [true; 2], "both a refusal and an insertion ran");
}

/// A capped rarity selection that excludes the oldest unfinished
/// member reserves it a slot: under a 1-slot cap the newer rare
/// member must yield to the unfinished one (whose progress the next
/// pass resumes), instead of starving it behind selection order.
#[test]
fn capped_selection_reserves_slots_for_unfinished_members() {
    let old: Vec<MapEntry> =
        parse_maps(b"1000-2000 r-xp 00000000 08:01 7 /lib/common.so\n").unwrap();
    let new: Vec<MapEntry> = parse_maps(
            b"1000-2000 r-xp 00000000 08:01 7 /lib/common.so\n3000-4000 r-xp 00000000 08:01 8 /lib/rare.so\n",
        )
        .unwrap();
    let sweep = vec![(1001u32, old), (1002u32, new)];
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(1001, 70, 71, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let mut selected = crate::discovery::engine::select_scan_candidates(&sweep, &Default::default(), 1, crate::discovery::engine::ScanPreference::LowestPid);
    assert_eq!(
        selected,
        vec![1002],
        "rarity alone picks the newer rare member (setup pin)"
    );
    let eligible = BTreeSet::from([1001u32, 1002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 1);
    assert_eq!(
        selected,
        vec![1001],
        "the oldest unfinished member is reserved its slot under the cap"
    );
}

/// Capped reservation prefers the oldest eligible unfinished member:
/// it displaces the rarity-lowest tail, or a younger unfinished
/// member when the missing one is older — never the reverse — and
/// skips ineligible pids and members already selected.
/// The capped selection keeps its kernel-thread exclusion and the
/// reservation's eligibility together: with one credit, the proved
/// kernel thread (pid 1) is excluded and counted, nothing more is
/// read after the first denial, and the unread member holding an
/// unfinished cursor (pid 4) stays eligible and is reserved.
#[test]
fn capped_selection_excludes_proved_kernel_threads_and_reserves_unread_unfinished() {
    let sweep: crate::discovery::engine::SweepSnapshots =
        (1..=4u32).map(|pid| (pid, Vec::new())).collect();
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    let (key, cursor) = decode_cursor_for_test(4, 70, 40, false, 0);
    assert!(budget.record_decode_cursor(key, cursor));
    let kthread = "1 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0".to_string();
    let mut reads = Vec::new();
    let mut credits = 1usize;
    let selected = crate::inspect_system::inventory_cgroup::capped_member_selection(
        &sweep,
        &[],
        &BTreeSet::new(),
        2,
        &mut budget,
        &Default::default(),
        &mut |pid| {
            reads.push(pid);
            Ok(kthread.clone())
        },
        &mut || {
            if credits == 0 {
                return false;
            }
            credits -= 1;
            true
        },
    );
    assert_eq!(reads, [1], "one charged read, none after the denial");
    assert_eq!(
        budget.kernel_thread_absences(),
        1,
        "the proved kernel thread is counted"
    );
    assert!(
        !selected.contains(&1),
        "the proved kernel thread is excluded: {selected:?}"
    );
    assert!(
        selected.contains(&4),
        "the unread unfinished member is reserved: {selected:?}"
    );
    assert_eq!(selected.len(), 2, "the cap holds: {selected:?}");
}

#[test]
fn capped_selection_reservation_prefers_oldest_eligible_unfinished() {
    let mut budget =
        CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
    for (pid, seq) in [(1001u32, 0u64), (1002u32, 5u64)] {
        let (key, cursor) = decode_cursor_for_test(pid, 70, u64::from(pid), false, seq);
        assert!(budget.record_decode_cursor(key, cursor));
    }
    // The missing oldest displaces the rarity-lowest tail member.
    let mut selected = vec![2001u32, 2002u32];
    let eligible = BTreeSet::from([1001u32, 2001u32, 2002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 2);
    assert_eq!(
        selected,
        vec![2001, 1001],
        "the oldest unfinished member displaces the tail"
    );
    // A cap full of younger unfinished work yields to an older
    // missing member (strict oldest-first across passes).
    let mut selected = vec![1002u32];
    let eligible = BTreeSet::from([1001u32, 1002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 1);
    assert_eq!(
        selected,
        vec![1001],
        "a missing older member displaces a younger unfinished one"
    );
    // A missing newer member waits behind selected older work.
    let mut selected = vec![1001u32];
    let eligible = BTreeSet::from([1001u32, 1002u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 1);
    assert_eq!(
        selected,
        vec![1001],
        "a missing newer member never displaces older unfinished work"
    );
    // An ineligible missing member never enters, even with a free slot.
    let mut selected = vec![1001u32];
    let eligible = BTreeSet::from([1001u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 2);
    assert_eq!(
        selected,
        vec![1001],
        "an ineligible missing member never enters the selection"
    );
    // A missing member fills a free slot oldest-first.
    let mut selected = vec![2001u32];
    let eligible = BTreeSet::from([1001u32, 2001u32]);
    budget.reserve_unfinished_selection(&mut selected, &eligible, 2);
    assert_eq!(
        selected,
        vec![2001, 1001],
        "a missing member fills a free slot oldest-first"
    );
}

/// Pins this thread's view mount-table reads to the rows of the host
/// table that the fixture's own files live on (their fdinfo mount ids)
/// plus the root mount. The split cells size their per-object leg to
/// the fixture's mappings, and the leg also bounds the mount table
/// (controller ruling 18:58, A): a host table larger than the leg
/// would otherwise move every pass boundary by one. Hold the returned
/// pair for the fixture's lifetime.
fn pin_compact_mountinfo(
    paths: &[&Path],
) -> (
    tempfile::NamedTempFile,
    crate::process::PinnedMountinfoGuard,
) {
    let mut ids = BTreeSet::new();
    for path in paths {
        let file = File::open(path).unwrap();
        let fdinfo = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&file)
        ))
        .unwrap();
        let id = fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .map(|id| id.trim().to_string())
            .expect("fdinfo names the mount id");
        ids.insert(id);
    }
    let host = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let rows: String = host
        .lines()
        .filter(|line| {
            let mut fields = line.split(' ');
            let id = fields.next().unwrap_or_default();
            let mount_point = fields.nth(3).unwrap_or_default();
            ids.contains(id) || mount_point == "/"
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert!(
        rows.lines().count() >= ids.len(),
        "every fixture mount has its row"
    );
    let mut table = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut table, rows.as_bytes()).unwrap();
    let guard = crate::process::pin_mountinfo_for_test(table.path());
    (table, guard)
}

/// Drive one scan pass with an armed budget: `limits` plus the carried
/// bundle (empty for pass one). Returns the outcome and the bundle the
/// pass takes back, so twins can thread real resume state across passes.
fn armed_scan_pass(
    fixture: &mut BracketFixture,
    limits: ScanLimits,
    carried: RetainedFileFacts,
) -> (Result<ScanOutcome, String>, RetainedFileFacts) {
    let mut budget = CaptureWorkBudget::new(limits).with_retained_file_facts(carried);
    let outcome = fixture.run(&mut budget);
    let carried = budget.take_retained_file_facts();
    (outcome, carried)
}

/// Whether the fixture's memory log shows a re-read at or after
/// `offset` (a resumed pass re-acquiring bytes, never a replay).
fn log_reread_at_or_after(fixture: &BracketFixture, offset: u64) -> bool {
    fixture.log.borrow().iter().any(|event| {
        event
            .strip_prefix("memory ")
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(at, _)| u64::from_str_radix(at, 16).ok())
            .is_some_and(|at| at >= offset)
    })
}

/// Whether the fixture's memory log shows a read starting exactly at
/// `offset`. A resumed pass re-reads from its frontier (or skips fully
/// swept mappings), so the exact mapping start appears only when the
/// pass scanned fresh.
fn log_has_memory_read_at(fixture: &BracketFixture, offset: u64) -> bool {
    fixture.log.borrow().iter().any(|event| {
        event
            .strip_prefix("memory ")
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(at, _)| u64::from_str_radix(at, 16).ok())
            .is_some_and(|at| at == offset)
    })
}

/// A truncated mapping snapshot is a resume point, never a completed
/// decode: the per-object leg covers the first data mapping fully but
/// stops 0x80 bytes into the second, before its interface triple. Pass
/// one must stay unfinished; pass two (fresh per-object budget) must
/// re-read the second mapping and find the triple.
#[test]
fn truncated_mapping_snapshot_resumes_and_never_completes() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert_eq!(
        first.modules()[0].tables.len(),
        1,
        "the first mapping decoded fully"
    );
    assert!(
        first.modules()[0].interfaces.is_empty(),
        "the triple past the truncation is not yet examined"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a truncated snapshot grants no finished-scan evidence"
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the truncated object carries an unfinished cursor, never a completed decode"
    );
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x7000),
        "pass two must re-read the truncated mapping, not replay it: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].interfaces.len(),
        1,
        "pass two finds the triple past the truncation: {:?}",
        second.modules()[0].interfaces
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "fully acquired passes converge"
    );
}

/// A held first decode proves no absence and never completes: pass one
/// scans a member-stop-held view whose data still holds pre-relocation
/// words (zero tables, no verified-absence row, an unfinished cursor);
/// pass two, after release and relocation, re-reads the data range and
/// decodes the table. A completed-empty cursor would replay the absence
/// instead of re-reading, losing every in-table call permanently.
#[test]
fn held_first_decode_withholds_and_rescans_after_release() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "pre-relocation words decode no tables"
    );
    assert!(
        first.modules()[0].interfaces.is_empty(),
        "pre-relocation words link no interfaces"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a held empty decode never finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        first.skipped()
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the held object carries an unfinished cursor, never a completed decode"
    );
    // Release lands and the loader relocates: the table appears in memory.
    BracketFixture::populate_provider_memory(&fixture.mem, 0, 8);
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "pass two must re-read the data range, not replay the absence: {:?}",
        fixture.log.borrow()
    );
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "pass two restarts at the mapping start, never mid-range: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "pass two decodes the relocated table"
    );
    assert_eq!(
        second.modules()[0].interfaces.len(),
        1,
        "pass two re-sweeps the interface range too: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the relocated decode finishes"
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// A held empty decode that stays empty files its row after
/// release: pass one (held, roomy) withholds over frozen words;
/// pass two, released, re-proves from word zero, finds nothing,
/// and completes the confirmed absence with its row.
#[test]
fn held_empty_decode_files_its_row_after_release() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "frozen words decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a held empty decode never finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        first.skipped()
    );
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "pass two re-proves its unproven prefix from word zero: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the re-proven pass completes the confirmed absence"
    );
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirmed absence files its row: {:?}",
        second.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// An unheld empty decode still withholds once: the first sighting of a
/// layout stages an unconfirmed partial cursor without filing the
/// verified-absence row; only a second pass over the same layout
/// completes the absence and files its row.
#[test]
fn first_empty_sighting_withholds_until_a_second_pass_confirms() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "a first-sighting empty decode never finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row before confirmation: {:?}",
        first.skipped()
    );
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the first sighting carries an unfinished cursor"
    );
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        second.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "confirmation re-reads, never replays: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "the second sighting completes the proven absence"
    );
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirmed absence files its row: {:?}",
        second.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// Without resume (single-shot engine and inspect scans) a held empty
/// decode files no verified-absence row — but still finishes:
/// finished-ness is the sole-gate input, and the engine's prompt
/// rescan (not a decode cursor) revisits the decode.
#[test]
fn unarmed_held_empty_decode_files_no_row_but_finishes() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::default();
    budget.set_scan_view_held(true);
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "pre-relocation words decode no tables"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "unarmed finished-ness is the sole input, not cursor permanence"
    );
}

/// Without resume, a clean unheld empty decode files its row on
/// the single pass: first evidence stands (the engine's owe and
/// retract heals it if a later scan disagrees).
#[test]
fn unarmed_unheld_empty_decode_files_its_row() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let outcome = fixture.run(&mut CaptureWorkBudget::default()).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "the clean single pass finishes"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the single-pass empty decode files its row: {:?}",
        outcome.skipped()
    );
}

/// A held pass over already-recorded partial progress still withholds:
/// pass one sweeps partway unheld (genuine partial frontiers, no tables
/// yet); pass two, held, resumes from those frontiers (the fully swept
/// first mapping is not re-read), decodes nothing new, and stages an
/// unfinished cursor with no row. Without the held clause the resumed
/// pass would complete its empty decode.
#[test]
fn held_resumed_pass_withholds_and_keeps_its_frontiers() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let tight = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, tight, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "the tight first pass stays partial"
    );
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget = CaptureWorkBudget::new(roomy).with_retained_file_facts(carried);
    budget.set_scan_view_held(true);
    fixture.log.borrow_mut().clear();
    let second = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert!(
        !log_has_memory_read_at(&fixture, 0x4000),
        "pass two resumes its frontiers instead of scanning fresh: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "frozen words decode no tables"
    );
    assert!(
        !second.modules()[0].tables_scan_finished,
        "a held resumed pass never finishes"
    );
    assert!(
        second
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row from a frozen snapshot: {:?}",
        second.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        1,
        "the held pass stages an unfinished cursor"
    );
}

/// Control: an unheld first sighting that decodes tables completes at
/// once — only empty decodes wait for confirmation.
#[test]
fn unheld_nonempty_first_sighting_completes_at_once() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert_eq!(first.modules()[0].tables.len(), 1);
    assert_eq!(first.modules()[0].interfaces.len(), 1);
    assert!(
        first.modules()[0].tables_scan_finished,
        "a decoded first sighting finishes"
    );
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "decoded tables owe no absence row: {:?}",
        first.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "a decoded first sighting completes its cursor"
    );
}

/// The held mark is consumed by exactly one scan: a second scan on the
/// same budget without a fresh mark files the row normally, proving no
/// mark leaks into later scans.
#[test]
fn held_mark_consumed_once_never_leaks_into_later_scans() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::default();
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the held scan files no row: {:?}",
        first.skipped()
    );
    let second = fixture.run(&mut budget).unwrap();
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the unmarked second scan files its row: {:?}",
        second.skipped()
    );
}

/// A withheld restart re-sweeps from word zero, not merely from the
/// re-read overlap: pass one scans held over zero bytes; relocation
/// then publishes a table at the mapping's first word, which a
/// nonzero restart frontier would skip even though its bytes re-read.
#[test]
fn withheld_restart_resweeps_from_word_zero() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    budget.set_scan_view_held(true);
    let first = fixture.run(&mut budget).unwrap();
    let carried = budget.take_retained_file_facts();
    assert!(first.modules()[0].tables.is_empty());
    assert!(!first.modules()[0].tables_scan_finished);
    // Relocation publishes the table at the mapping's first word.
    let mut table = vec![0u8; 69 * 8];
    table[..2].copy_from_slice(&[2, 40]);
    for slot in 0..68 {
        let pointer: u64 = match slot {
            0 => 0x1100,
            1 => 0,
            _ => 0x9100,
        };
        table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
    }
    use std::os::unix::fs::FileExt as _;
    fixture.mem.write_all_at(&table, 0x4000).unwrap();
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the restarted sweep examines word zero: {:?}",
        second.modules()[0].tables
    );
}

/// Devin's shape: a partial pre-relocation first pass must never
/// complete empty after relocation. Pass one sweeps partway unheld
/// over zero bytes; relocation then publishes a table in the swept
/// prefix; the roomy second pass keeps advancing (lazy re-proof:
/// a mid-advance pass never stalls for its owed prefix), so the
/// relocated table waits; the third pass finds its resumed frontier
/// at the region end, re-sweeps from word zero to re-prove the
/// prefix, recovers the table, and finishes (no verified-absence
/// row on a nonempty decode).
#[test]
fn partial_prerelocation_first_pass_never_completes_empty() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let tight = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, tight, RetainedFileFacts::default());
    let first = first.unwrap();
    assert_eq!(first.modules().len(), 1);
    assert!(
        first.modules()[0].tables.is_empty(),
        "zero bytes decode no tables"
    );
    assert!(
        !first.modules()[0].tables_scan_finished,
        "the tight first pass stays partial"
    );
    // Relocation publishes the table in the already swept prefix.
    BracketFixture::populate_provider_memory(&fixture.mem, 0, 8);
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    fixture.log.borrow_mut().clear();
    let (second, carried) = armed_scan_pass(&mut fixture, roomy, carried);
    let second = second.unwrap();
    assert!(
        !log_has_memory_read_at(&fixture, 0x4000),
        "the mid-advance pass keeps advancing, never re-sweeps: {:?}",
        fixture.log.borrow()
    );
    assert!(
        second.modules()[0].tables.is_empty(),
        "the relocated prefix table waits for the re-prove pass"
    );
    assert!(
        !second.modules()[0].tables_scan_finished,
        "the unproven prefix still withholds"
    );
    assert!(
        second
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row over an unproven prefix: {:?}",
        second.skipped()
    );
    fixture.log.borrow_mut().clear();
    let (third, carried) = armed_scan_pass(&mut fixture, roomy, carried);
    let third = third.unwrap();
    assert!(
        log_has_memory_read_at(&fixture, 0x4000),
        "the at-end pass re-sweeps its unproven prefix from word zero: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        third.modules()[0].tables.len(),
        1,
        "the re-sweep recovers the relocated prefix table"
    );
    assert_eq!(
        third.modules()[0].interfaces.len(),
        1,
        "the re-sweep re-links the interface range too"
    );
    assert!(
        third.modules()[0].tables_scan_finished,
        "the recovered decode finishes"
    );
    assert!(
        third
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "no verified-absence row on a nonempty decode: {:?}",
        third.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the recovered decode converges"
    );
}
