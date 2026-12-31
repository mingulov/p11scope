
/// Cold-view twin: a dead leader with an exited member and a live member
/// shows empty TGID maps while the group is alive, so zero reads keep
/// the established wording — never the exit naming. The scripted zero
/// mem stands in for the exited member's per-tid reads; the pin, the
/// empty TGID maps and the live member are real.
#[test]
fn zero_byte_snapshot_of_a_live_group_with_an_exited_member_keeps_the_read_wording() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    let mut group = ColdLeaderSubject::spawn(2);
    group.leave_leader();
    group.exit_one_worker();
    let pid = group.pid();
    assert!(
        crate::process::main_thread_finished(pid),
        "the leader really exited"
    );
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .expect("TGID maps are readable")
            .is_empty(),
        "a zombie-leader group shows empty TGID maps while alive"
    );
    let view =
        ProcessView::open(ProcessViewId::for_test(76), pid).expect("a cold view opens on the live group");
    assert!(view.still_the_same(), "the pin reads the live group");
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pin proves the group alive"
    );
    let mut fixture = BracketFixture::new(8, false);
    fixture.mem.set_len(0).unwrap();
    let identity = scopekit_identity::file::keys::StatFileId::from_word(37, 9, None);
    fixture.mapped = Some((identity, identity));
    let hooks = HookRegistry::builtin();
    let hints = [fixture.path.clone()];
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &hooks,
        },
        &view,
        &mut CaptureWorkBudget::default(),
        &mut fixture,
        true,
    )
    .expect("a live-group scan names its gaps, it does not error");
    assert!(view.still_the_same(), "the group is still alive");
    group.call_three();
    let reasons: Vec<&str> = outcome
        .skipped()
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("read 0 of")
                && reason.contains("the read returned no bytes")),
        "the live-group zero-byte read keeps its wording: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains("the process exited during the snapshot")),
        "a live group is never exit-worded: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "zero examined bytes claim no verified absence: {reasons:?}"
    );
}

/// Fail-closed twin: an unprovable fallback pin (`still_the_same() ==
/// false` with no start time) on a live, mapped process must not name
/// an exit — a transient stat failure or missing start time never
/// proves an exit without maps proof. Helper-level: the scan entry
/// check rejects unprovable views before any data read, so the rename
/// decision itself is the seam that keeps the read wording.
#[test]
fn zero_byte_snapshot_of_an_unprovable_live_process_keeps_the_read_wording() {
    let pid = std::process::id();
    let view = crate::process::unprovable_process_view_for_test(ProcessViewId::for_test(77), pid)
        .expect("an unprovable view opens on the live process");
    assert!(
        !view.still_the_same(),
        "the unprovable pin reads not-the-same on a live pid"
    );
    assert_ne!(
        view.original_exited(),
        Ok(true),
        "no exit is proven without a start time"
    );
    assert!(
        !std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .expect("live maps are readable")
            .is_empty(),
        "the live process stays mapped"
    );
    assert!(
        !zero_read_names_exit(&view, None),
        "an unproven pin never names an exit without maps proof"
    );
}

/// No-table suppression, partial-read arm: a data mapping that yields
/// bytes and then hits the zero-byte stop still truncates its module —
/// the per-mapping partial row stays, but the verified-absence marker
/// must not claim a complete scan from a truncated snapshot.
#[test]
fn partial_snapshot_followed_by_a_zero_read_keeps_no_verified_absence_row() {
    let mut f = BracketFixture::new(8, false);
    let code = f
        .maps_a
        .lines()
        .find(|line| line.contains(" r-xp ") && line.contains("provider.so"))
        .expect("the fixture still maps provider code")
        .to_string();
    let data_line = f
        .maps_a
        .lines()
        .find(|line| line.contains(" rw-p ") && line.contains("provider.so"))
        .expect("the fixture still carries the rw-p range");
    let identity = data_line
        .split_once("00002000 ")
        .expect("the rw-p offset still pins the identity")
        .1;
    let huge_maps = format!("{code}\n4000-204000 rw-p 00002000 {identity}\n");
    f.maps_a = huge_maps.clone();
    f.maps_b = huge_maps;
    f.mem.set_len(0x5000).unwrap();
    let identity = scopekit_identity::file::keys::StatFileId::from_word(37, 9, None);
    f.mapped = Some((identity, identity));
    let outcome = f
        .run(&mut CaptureWorkBudget::default())
        .expect("a partial scan names its gaps, it does not error");
    let reasons: Vec<&str> = outcome
        .skipped()
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("read 4096 of 2097152 bytes")),
        "the partial zero-stop names its shortfall: {reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.contains(NO_TABLE_FOUND_MARKER)),
        "a truncated snapshot claims no verified absence: {reasons:?}"
    );
}

#[test]
fn a_pointer_into_data_or_nowhere_rejects_the_whole_candidate() {
    let maps = parse_maps(
        b"1000-2000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              2000-3000 rw-p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let build = |bad: u64| {
        let mut snapshot = vec![0u8; 8 + 68 * 8];
        snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
        for slot in 0..68 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
        snapshot[8..16].copy_from_slice(&bad.to_ne_bytes());
        snapshot
    };
    assert_eq!(
        detect_tables(
            &build(0x1600),
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .len(),
        1
    );
    assert!(
        detect_tables(
            &build(0x2500),
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .is_empty()
    ); // rw- data
    assert!(
        detect_tables(
            &build(0x9000),
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .is_empty()
    ); // unmapped
    // Every slot NULL: a zeroed page is not a table.
    assert!(
        detect_tables(
            &vec![0u8; 8 + 68 * 8],
            0x2000,
            &map_index,
            &mut CaptureWorkBudget::default()
        )
        .0
        .is_empty()
    );
    // One NULL slot among live ones is legitimate evidence, not a rejection.
    let mut with_null = build(0x1600);
    with_null[16..24].copy_from_slice(&0u64.to_ne_bytes());
    let (tables, _) = detect_tables(
        &with_null,
        0x2000,
        &map_index,
        &mut CaptureWorkBudget::default(),
    );
    assert_eq!(tables[0].null_entries.len(), 1);
    assert_eq!(tables[0].entries.len(), 67);
}

#[test]
fn exact_table_addresses_keep_non_null_fields_in_canonical_order() {
    let mut snapshot = vec![0u8; 8 + 68 * 8];
    snapshot[..8].copy_from_slice(&0x2802u64.to_ne_bytes());
    snapshot[8..16].copy_from_slice(&0x1110u64.to_ne_bytes());
    snapshot[16..24].copy_from_slice(&0u64.to_ne_bytes());
    snapshot[24..32].copy_from_slice(&0x3330u64.to_ne_bytes());

    assert_eq!(
        exact_table_addresses(&snapshot, LinuxLayout::Lp64).unwrap(),
        [0x1110, 0x3330]
    );
}

#[test]
fn cgroup_shared_control_stops_actual_scan_charge() {
    let control = scopekit_cgroup::walk::CollectionControl::new(None);
    let checked = control.clone();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(CollectionWork::new(move |_| checked.check().is_ok()));
    assert!(budget.charge(1));
    control.cancel();
    assert!(
        !budget.charge(1),
        "a stopped collection cannot continue decoded-record work"
    );
}

#[test]
fn cgroup_shared_control_stops_actual_scan_and_maps_reads() {
    let control = scopekit_cgroup::walk::CollectionControl::new(None);
    let checked = control.clone();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(CollectionWork::new(move |_| checked.check().is_ok()));
    assert_eq!(budget.allowed_io(0, 10), 10);
    struct StopAfterRead {
        control: scopekit_cgroup::walk::CollectionControl,
        reads: Arc<std::sync::atomic::AtomicUsize>,
        bytes: std::io::Cursor<Vec<u8>>,
    }
    impl std::io::Read for StopAfterRead {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let read = self.bytes.read(out)?;
            self.control.cancel();
            Ok(read)
        }
    }
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader = StopAfterRead {
        control: control.clone(),
        reads: reads.clone(),
        bytes: std::io::Cursor::new(b"1000-2000 r-xp 00000000 08:01 7 /lib/a.so\n".to_vec()),
    };
    let result = read_maps_checked(
        reader,
        &mut budget,
        MapsReadLimits {
            max_bytes: 1024,
            max_entries: 10,
            chunk: 8,
        },
        || Some(1),
        &mut MapsReadBuffers::default(),
    );
    assert!(
        result.is_err(),
        "the production maps read loop must stop after cancellation"
    );
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "no second read after the checkpoint observes cancellation"
    );
    assert_eq!(
        budget.allowed_io(0, 10),
        0,
        "the deep scan read boundary must poll control"
    );
    assert_eq!(
        budget.allowed_capture_io(10),
        0,
        "the maps sweep read boundary must poll control"
    );
}

#[test]
fn work_budget_allows_exact_ceiling_and_rejects_overflow() {
    let mut budget = CaptureWorkBudget::with_work_ceiling(4);
    assert!(budget.charge(4));
    assert!(!budget.charge(1));
    budget.set_work_units_for_test(u64::MAX);
    assert!(!budget.charge(1));
}

#[test]
fn near_miss_field_validation_stops_at_work_ceiling() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut snapshot = vec![0u8; 8 + 104 * 8];
    snapshot[..8].copy_from_slice(&0x0203u64.to_ne_bytes());
    for slot in 0..104 {
        let at = 8 + slot * 8;
        snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
    }
    snapshot[8 + 103 * 8..8 + 104 * 8].copy_from_slice(&0x9000u64.to_ne_bytes());
    let mut budget = CaptureWorkBudget::with_work_ceiling(104);
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert!(tables.is_empty());
    assert_eq!(skipped, vec![WORK_CEILING_REASON]);
}

#[test]
fn taking_an_empty_stop_does_not_hide_a_later_work_stop() {
    let mut budget = CaptureWorkBudget::with_work_ceiling(0);
    assert_eq!(budget.take_scan_stop_reason(), None);
    assert!(!budget.charge(1));
    assert_eq!(budget.take_scan_stop_reason(), Some(WORK_CEILING_REASON));
    assert_eq!(budget.take_scan_stop_reason(), None);
}

/// Synthetic ELF64 with `e_phnum == PN_XNUM` (the real count
/// rides section 0's `sh_info`) but a zero `e_phentsize`: the
/// byte cap computes 0 while the count stays billion-scale.
fn write_zero_phentsize_xnum_elf(path: &std::path::Path) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&128u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&0u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn zero_phentsize_xnum_does_not_stop_scan_pass_for_later_providers() {
    let dir = tempfile::tempdir().unwrap();
    let crafted_path = dir.path().join("zero-phentsize.so");
    write_zero_phentsize_xnum_elf(&crafted_path);
    let crafted = File::open(&crafted_path).unwrap();
    let sound_path = dir.path().join("sound.so");
    std::fs::copy("/bin/sh", &sound_path).unwrap();
    let sound = File::open(&sound_path).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let first = read_raw_scan_facts_budgeted(&crafted, &[], &mut budget);
    assert!(
        first.is_err(),
        "the crafted file is refused as its own file"
    );
    assert_eq!(
        budget.stopped_reason(),
        None,
        "a corrupt file must not stop the pass"
    );
    let second = read_raw_scan_facts_budgeted(&sound, &[], &mut budget);
    assert!(second.is_ok(), "later providers still scan: {second:?}");
}

#[test]
fn deadline_polling_uses_the_local_window_boundary_after_variable_work() {
    let maps = parse_maps(b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let second_offset = 4095 * WORD;
    let mut snapshot = vec![0u8; second_offset + 8 + 104 * WORD];
    for offset in [0, second_offset] {
        snapshot[offset..offset + 8].copy_from_slice(&0x0203u64.to_ne_bytes());
        for slot in 0..104 {
            let at = offset + 8 + slot * WORD;
            snapshot[at..at + WORD].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
    }
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(10));
    let mut polls = 0;
    let (tables, skipped) = detect_tables_with_clock(
        LinuxLayout::Lp64,
        &snapshot,
        0x7000,
        &map_index,
        &mut budget,
        None,
        &[],
        || {
            polls += 1;
            Some(if polls == 1 { 0 } else { 10 })
        },
    );
    assert_eq!(polls, 2, "initial and next local 4096-window boundary");
    assert!(
        tables
            .iter()
            .any(|table| table.address == 0x7000 + second_offset as u64)
    );
    assert_eq!(skipped, vec![SCAN_DEADLINE_REASON]);
}

#[test]
fn maps_reader_distinguishes_eof_byte_entry_io_and_deadline_bounds() {
    use std::io::Cursor;

    let run = |input: &[u8], max_bytes, max_entries, total_bytes, clock: Vec<Option<u64>>| {
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes,
        });
        budget.set_deadline(Some(5));
        let mut clock = clock.into_iter();
        read_maps_with_limits(
            Cursor::new(input),
            &mut budget,
            max_bytes,
            max_entries,
            4,
            || clock.next().unwrap_or(Some(0)),
        )
        .map(|(bytes, stops)| {
            let reasons: Vec<&str> = stops.into_iter().map(|stop| stop.reason()).collect();
            (bytes, reasons)
        })
        .unwrap()
    };

    let (_, reasons) = run(b"aa\nbb\n", 6, 10, 100, vec![Some(0), Some(0), Some(0)]);
    assert!(
        reasons.is_empty(),
        "exact EOF is not a byte cut: {reasons:?}"
    );

    let (bytes, reasons) = run(b"aa\nbb\n", 5, 10, 100, vec![Some(0), Some(0), Some(0)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&MAPS_CEILING_REASON));

    let (bytes, reasons) = run(b"aa\nbb\n", 100, 1, 100, vec![Some(0), Some(0), Some(0)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&MAPS_ENTRY_CEILING_REASON));

    let (bytes, reasons) = run(b"aa\nbb\n", 100, 10, 3, vec![Some(0), Some(0), Some(0)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&IO_CEILING_REASON));

    let (bytes, reasons) = run(b"aa\nbb\n", 5, 1, 100, vec![Some(0), Some(0), Some(10)]);
    assert_eq!(bytes, b"aa\n");
    assert!(reasons.contains(&MAPS_CEILING_REASON));
    assert!(reasons.contains(&MAPS_ENTRY_CEILING_REASON));
}

#[test]
fn budgeted_elf_reader_never_overspends_or_reads_after_deadline() {
    let short = tempfile::tempfile().unwrap();
    short.set_len(8).unwrap();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 8,
        total_bytes: 7,
    });
    let mut requests = Vec::new();
    let error = read_elf_snapshot_with(
        &short,
        &mut budget,
        |_| None,
        |file, bytes, offset| {
            requests.push(bytes.len());
            file.read_at(bytes, offset)
        },
    )
    .unwrap_err();
    assert!(error.contains(IO_CEILING_REASON), "{error}");
    assert_eq!(
        requests,
        [7],
        "the underlying reader sees only admitted bytes"
    );
    assert_eq!(budget.attempted_io_bytes(), 7);

    let mut budget = CaptureWorkBudget::default();
    let mut reads = 0;
    let error = read_elf_snapshot_with(
        &short,
        &mut budget,
        |_| Some(SCAN_DEADLINE_REASON),
        |file, bytes, offset| {
            reads += 1;
            file.read_at(bytes, offset)
        },
    )
    .unwrap_err();
    assert!(error.contains(SCAN_DEADLINE_REASON), "{error}");
    assert_eq!(
        reads, 0,
        "an expired deadline refuses before the first read"
    );
    assert_eq!(budget.attempted_io_bytes(), 0);

    let long = tempfile::tempfile().unwrap();
    long.set_len((READ_CHUNK + 1) as u64).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let mut reads = 0;
    let error = read_elf_snapshot_with(
        &long,
        &mut budget,
        |_| {
            polls += 1;
            (polls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        |file, bytes, offset| {
            reads += 1;
            file.read_at(bytes, offset)
        },
    )
    .unwrap_err();
    assert!(error.contains(SCAN_DEADLINE_REASON), "{error}");
    assert_eq!(polls, 2);
    assert_eq!(reads, 1, "expiry between chunks prevents the next read");
    assert_eq!(budget.attempted_io_bytes(), READ_CHUNK as u64);
}

#[test]
fn maps_reader_trims_incomplete_lines_on_deadline_and_clock_failure() {
    use std::io::Cursor;

    for (clock, reason) in [
        (vec![Some(0), Some(10)], SCAN_DEADLINE_REASON),
        (vec![Some(0), None], SCAN_CLOCK_REASON),
    ] {
        let mut budget = CaptureWorkBudget::new(ScanLimits::default());
        budget.set_deadline(Some(5));
        let mut clock = clock.into_iter();
        let (bytes, reasons) =
            read_maps_with_limits(Cursor::new(b"aa\nbb\n"), &mut budget, 100, 10, 4, || {
                clock.next().unwrap_or(Some(0))
            })
            .unwrap();
        assert_eq!(bytes, b"aa\n");
        assert!(
            reasons.iter().any(|stop| stop.reason() == reason),
            "{reasons:?}"
        );
    }
}

/// Task 11 fix round 2 (csf_ce5962b root closure): the live engine's
/// per-record snapshot is refused whole — never trimmed — at the byte,
/// entry, and total-I/O ceilings and at the batch deadline; an already
/// expired deadline refuses before a byte is read, on every read of the
/// stopped batch, not only the once the reader reports it.
#[test]
fn live_maps_snapshot_is_refused_whole_at_every_bound() {
    use std::io::Cursor;

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let snapshot = |budget: &mut CaptureWorkBudget, input: &[u8], clock: Vec<Option<u64>>| {
        let mut clock = clock.into_iter();
        read_maps_or_refuse(Cursor::new(input), budget, || {
            clock.next().unwrap_or(Some(0))
        })
        .map_err(|error| error.to_string())
    };

    // Lines long enough that the byte ceiling lands before the entry ceiling.
    let long_line = [&line[..line.len() - 1], &[b'p'; 64][..], b"\n"].concat();
    let oversized =
        long_line.repeat(usize::try_from(MAX_MAPS_BYTES).unwrap() / long_line.len() + 1);
    assert!(u64::try_from(oversized.len()).unwrap() > MAX_MAPS_BYTES);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        snapshot(&mut budget, &oversized, vec![]).err(),
        Some(MAPS_CEILING_REASON.into()),
        "one byte over the byte ceiling is refused, not trimmed"
    );

    let short_line: &[u8] = b"0-1 ---p 0 0:0 0\n";
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        snapshot(&mut budget, &short_line.repeat(MAX_MAP_ENTRIES + 1), vec![]).err(),
        Some(MAPS_ENTRY_CEILING_REASON.into()),
        "one entry over the entry ceiling is refused, not trimmed"
    );

    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 8,
    });
    assert_eq!(
        snapshot(&mut budget, &line.repeat(2), vec![]).err(),
        Some(IO_CEILING_REASON.into()),
        "the capture's total-I/O ceiling refuses the snapshot"
    );

    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(5));
    assert_eq!(
        snapshot(
            &mut budget,
            &line.repeat(2),
            vec![Some(0), Some(0), Some(10)]
        )
        .err(),
        Some(SCAN_DEADLINE_REASON.into()),
        "a deadline reached during the read refuses the snapshot"
    );

    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(5));
    for attempt in 1..=2 {
        assert_eq!(
            snapshot(&mut budget, line, vec![Some(10)]).err(),
            Some(SCAN_DEADLINE_REASON.into()),
            "read {attempt} of a stopped batch is refused"
        );
        assert_eq!(
            budget.attempted_io_bytes(),
            0,
            "read {attempt} read nothing"
        );
    }

    let mut budget = CaptureWorkBudget::default();
    let entries = snapshot(&mut budget, line, vec![]).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        budget.attempted_io_bytes(),
        u64::try_from(line.len()).unwrap(),
        "a complete snapshot is charged to the capture's I/O total"
    );
}

/// The buffer-reusing maps read returns exactly what the fresh-buffer
/// read returns: the same entries on success, the same refusal at the
/// byte, entry and total-I/O ceilings and at the batch deadline
/// (including an already-expired one), and the same I/O charge. One
/// shared buffer serves every case in sequence, including a small read
/// right after the oversized one, so cross-read reuse is covered too.
#[test]
fn reused_maps_buffers_match_fresh_reads_at_every_ceiling() {
    use std::io::Cursor;

    enum BudgetKind {
        Default,
        CappedTotal(u64),
        Deadline(u64),
    }
    fn make_budget(kind: &BudgetKind) -> CaptureWorkBudget {
        match *kind {
            BudgetKind::Default => CaptureWorkBudget::default(),
            BudgetKind::CappedTotal(total_bytes) => CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: u64::MAX,
                total_bytes,
            }),
            BudgetKind::Deadline(at) => {
                let mut budget = CaptureWorkBudget::default();
                budget.set_deadline(Some(at));
                budget
            }
        }
    }

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let long_line = [&line[..line.len() - 1], &[b'p'; 64][..], b"\n"].concat();
    let oversized =
        long_line.repeat(usize::try_from(MAX_MAPS_BYTES).unwrap() / long_line.len() + 1);
    assert!(u64::try_from(oversized.len()).unwrap() > MAX_MAPS_BYTES);
    let short_line: &[u8] = b"0-1 ---p 0 0:0 0\n";
    let many_entries = short_line.repeat(MAX_MAP_ENTRIES + 1);
    let two_lines = line.repeat(2);

    struct Case<'a> {
        name: &'static str,
        input: &'a [u8],
        kind: BudgetKind,
        script: Vec<Option<u64>>,
    }
    let cases = vec![
        Case {
            name: "complete",
            input: line,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "byte ceiling",
            input: &oversized,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "complete after oversized",
            input: line,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "entry ceiling",
            input: &many_entries,
            kind: BudgetKind::Default,
            script: vec![],
        },
        Case {
            name: "total-I/O ceiling",
            input: &two_lines,
            kind: BudgetKind::CappedTotal(8),
            script: vec![],
        },
        Case {
            name: "deadline during read",
            input: &two_lines,
            kind: BudgetKind::Deadline(5),
            script: vec![Some(0), Some(0), Some(10)],
        },
        Case {
            name: "expired deadline",
            input: line,
            kind: BudgetKind::Deadline(5),
            script: vec![Some(10)],
        },
    ];

    let mut bufs = MapsReadBuffers::default();
    for case in &cases {
        let mut fresh_budget = make_budget(&case.kind);
        let mut fresh_clock = case.script.clone().into_iter();
        let fresh = read_maps_or_refuse(Cursor::new(case.input), &mut fresh_budget, || {
            fresh_clock.next().unwrap_or(Some(0))
        })
        .map_err(|error| error.to_string());
        let fresh_io = fresh_budget.attempted_io_bytes();

        let mut reused_budget = make_budget(&case.kind);
        let mut reused_clock = case.script.clone().into_iter();
        let reused = read_maps_or_refuse_with_buffers(
            Cursor::new(case.input),
            &mut reused_budget,
            || reused_clock.next().unwrap_or(Some(0)),
            &mut bufs,
        )
        .map_err(|error| error.to_string());
        let reused_io = reused_budget.attempted_io_bytes();

        assert_eq!(
            reused, fresh,
            "{}: the reused-buffer read differs from the fresh read",
            case.name
        );
        assert_eq!(
            reused_io, fresh_io,
            "{}: the reused-buffer read charges different I/O",
            case.name
        );
    }
}

/// A maps buffer reused across reads is truncated between them: the
/// second read sees only its own bytes, and neither allocation grows.
/// (Mutation: dropping the truncate makes the short read return the
/// long one's entries plus its own.)
#[test]
fn reused_maps_buffer_is_truncated_between_reads() {
    use std::io::Cursor;

    let long: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 11 /a.so\n7f0000001000-7f0000002000 r--p 00001000 08:01 11 /a.so\n7f0000002000-7f0000003000 rw-p 00002000 00:00 0\n";
    let short: &[u8] = b"400000-401000 r-xp 00000000 08:01 22 /b\n";

    let mut bufs = MapsReadBuffers::default();
    let mut budget = CaptureWorkBudget::default();
    let first =
        read_maps_or_refuse_with_buffers(Cursor::new(long), &mut budget, || Some(0), &mut bufs)
            .unwrap();
    assert_eq!(first.len(), 3);
    let (bytes_cap, chunk_cap) = bufs.capacities();

    let mut budget = CaptureWorkBudget::default();
    let second =
        read_maps_or_refuse_with_buffers(Cursor::new(short), &mut budget, || Some(0), &mut bufs)
            .unwrap();

    let mut budget = CaptureWorkBudget::default();
    let fresh = read_maps_or_refuse(Cursor::new(short), &mut budget, || Some(0)).unwrap();
    assert_eq!(
        second, fresh,
        "the reused buffer leaked the previous read into this one"
    );
    assert_eq!(second.len(), 1);
    assert_eq!(
        bufs.capacities().0,
        bytes_cap,
        "the bytes buffer reallocated between reads"
    );
    assert_eq!(
        bufs.capacities().1,
        chunk_cap,
        "the chunk buffer reallocated between reads"
    );
}

/// Heap allocations per 1,000 maps reads, fresh vs reused buffers (C7
/// A2 measurement; the counter is per thread, so this runs in the
/// default suite; `--nocapture` prints the counts). Counts the
/// byte-read level only, so the delta is exactly the scratch reuse;
/// parsing allocates identically on identical bytes. The reused
/// buffers allocate once each, on the first read, and never again.
#[test]
fn maps_reuse_allocation_count_per_thousand_reads() {
    use std::io::Cursor;

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let input = line.repeat(40);
    let read_fresh = || {
        let mut budget = CaptureWorkBudget::default();
        let (bytes, reasons) = read_maps_with_limits(
            Cursor::new(input.as_slice()),
            &mut budget,
            MAX_MAPS_BYTES,
            MAX_MAP_ENTRIES,
            64 * 1024,
            || Some(0),
        )
        .unwrap();
        assert!(reasons.is_empty());
        assert_eq!(bytes.len(), input.len());
    };
    let (_, fresh_allocs, fresh_bytes) = crate::test_alloc::count_allocs_during(|| {
        for _ in 0..1000 {
            read_fresh();
        }
    });

    let mut bufs = MapsReadBuffers::default();
    let (_, reused_allocs, reused_bytes) = crate::test_alloc::count_allocs_during(|| {
        for _ in 0..1000 {
            let mut budget = CaptureWorkBudget::default();
            let reasons = read_maps_bytes_with_buffers(
                Cursor::new(input.as_slice()),
                &mut budget,
                MAX_MAPS_BYTES,
                MAX_MAP_ENTRIES,
                64 * 1024,
                || Some(0),
                &mut bufs,
            )
            .unwrap();
            assert!(reasons.is_empty());
            assert_eq!(bufs.bytes().len(), input.len());
        }
    });

    println!("fresh per 1000 reads: {fresh_allocs} allocs, {fresh_bytes} bytes");
    println!("reused per 1000 reads: {reused_allocs} allocs, {reused_bytes} bytes");
    assert!(
        fresh_allocs >= 2000,
        "a fresh read allocates its bytes and its chunk: {fresh_allocs}"
    );
    assert!(
        reused_allocs <= 2,
        "reused buffers allocate only on the first read: {reused_allocs}"
    );
}
