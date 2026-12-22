
/// The absolute 64 MiB cap still refuses a resumable read (only the
/// per-object leg parks): the same nine-read shape as the one-shot.
#[test]
fn mountinfo_resumable_reader_refuses_past_the_absolute_cap() {
    let mut steps: Vec<_> = (0..8)
        .map(|_| ReaderStep::Bytes(vec![b'x'; 8 << 20]))
        .collect();
    steps.push(ReaderStep::Bytes(vec![b'x'; 1]));
    let mut excess = RecordingReader::new(steps);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut progress = MountinfoProgress::default();
    assert_eq!(
        read_mountinfo_resumable_with(&mut excess, &mut budget, 8 << 20, |_| None, &mut progress)
            .unwrap_err().to_string(),
        MOUNTINFO_CEILING_REASON
    );
    assert_eq!(excess.requests, [vec![8 << 20; 8], vec![1]].concat());
}

/// A zero leg admits nothing on the resumable path too: it refuses
/// without reading (parking would never progress).
#[test]
fn mountinfo_resumable_reader_refuses_a_zero_leg() {
    let mut reader = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec())]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 0,
        total_bytes: u64::MAX,
    });
    let mut progress = MountinfoProgress::default();
    assert_eq!(
        read_mountinfo_resumable_with(&mut reader, &mut budget, 8, |_| None, &mut progress)
            .unwrap_err().to_string(),
        MOUNTINFO_CEILING_REASON
    );
    assert!(reader.requests.is_empty());
}

#[test]
fn mountinfo_reader_refuses_a_zero_per_object_leg() {
    let mut reader = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 0,
        total_bytes: u64::MAX,
    });
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap_err().to_string(),
        MOUNTINFO_CEILING_REASON
    );
    assert!(reader.requests.is_empty(), "nothing is read");
    assert_eq!(budget.attempted_io_bytes(), 0);
}

#[test]
fn mountinfo_reader_charges_lines_and_reused_aggregate_budget() {
    let exact_lines = vec![b'\n'; MAX_MOUNTINFO_ENTRIES];
    let mut exact = RecordingReader::new([ReaderStep::Bytes(exact_lines), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    assert!(read_mountinfo_with(&mut exact, &mut budget, 2 * 1024 * 1024, |_| None).is_ok());
    let first_bytes = budget.attempted_io_bytes();
    assert_eq!(exact.requests.len(), 2);

    let mut excess =
        RecordingReader::new([ReaderStep::Bytes(vec![b'\n'; MAX_MOUNTINFO_ENTRIES + 1])]);
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 2 * 1024 * 1024, |_| None).unwrap_err().to_string(),
        MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        first_bytes + u64::try_from(MAX_MOUNTINFO_ENTRIES + 1).unwrap()
    );
}

#[test]
fn mountinfo_reader_retries_interrupted_reads_but_refuses_other_partial_errors() {
    let mut interrupted = RecordingReader::new([
        ReaderStep::Bytes(b"17 ".to_vec()),
        ReaderStep::Error(std::io::ErrorKind::Interrupted),
        ReaderStep::Bytes(b"1\n".to_vec()),
        ReaderStep::Eof,
    ]);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        read_mountinfo_with(&mut interrupted, &mut budget, 3, |_| None).unwrap(),
        "17 1\n"
    );
    assert_eq!(interrupted.requests.len(), 4, "EINTR and EOF are attempts");
    assert_eq!(budget.attempted_io_bytes(), 5);
    assert_eq!(
        budget.work_units_count(),
        5,
        "four attempts plus one observed line"
    );

    let mut failed = RecordingReader::new([
        ReaderStep::Bytes(b"17 1 8:1 /".to_vec()),
        ReaderStep::Error(std::io::ErrorKind::Other),
    ]);
    let mut budget = CaptureWorkBudget::default();
    assert!(read_mountinfo_with(&mut failed, &mut budget, 32, |_| None).is_err());
    assert_eq!(failed.requests.len(), 2);
    assert_eq!(budget.attempted_io_bytes(), 10);
}

#[test]
fn mountinfo_reader_never_reads_after_exhaustion_and_rechecks_deadline_before_publish() {
    for (mut budget, reason) in [
        (
            CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: 0,
                total_bytes: 8,
            }),
            MOUNTINFO_CEILING_REASON,
        ),
        (
            CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: 8,
                total_bytes: 0,
            }),
            IO_CEILING_REASON,
        ),
    ] {
        let mut reader = RecordingReader::new([ReaderStep::Bytes(b"x".to_vec())]);
        assert_eq!(
            read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap_err().to_string(),
            reason
        );
        assert!(reader.requests.is_empty());
    }

    let mut aggregate_exact =
        RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 4,
    });
    assert_eq!(
        read_mountinfo_with(&mut aggregate_exact, &mut budget, 8, |_| None).unwrap_err().to_string(),
        IO_CEILING_REASON
    );
    assert_eq!(
        aggregate_exact.requests,
        [4],
        "aggregate exhaustion refuses without an EOF probe"
    );
    assert_eq!(budget.attempted_io_bytes(), 4);

    let mut budget = CaptureWorkBudget::default();
    assert!(!budget.charge(u64::MAX));
    let mut stopped = RecordingReader::new([ReaderStep::Bytes(b"x".to_vec())]);
    assert_eq!(
        read_mountinfo_with(&mut stopped, &mut budget, 8, |_| None).unwrap_err().to_string(),
        WORK_CEILING_REASON
    );
    assert!(stopped.requests.is_empty());

    let mut deadline =
        RecordingReader::new([ReaderStep::Bytes(b"17 1\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut deadline, &mut budget, 8, |_| {
        polls += 1;
        (polls == 3).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err().to_string();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(deadline.requests.len(), 2);
    assert_eq!(polls, 3, "before each read and after EOF publication");

    let mut between = RecordingReader::new([
        ReaderStep::Bytes(b"17 ".to_vec()),
        ReaderStep::Bytes(b"1\n".to_vec()),
    ]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    assert_eq!(
        read_mountinfo_with(&mut between, &mut budget, 3, |_| {
            polls += 1;
            (polls == 2).then_some(SCAN_DEADLINE_REASON)
        })
        .unwrap_err().to_string(),
        SCAN_DEADLINE_REASON
    );
    assert_eq!(between.requests.len(), 1, "expiry prevents the next chunk");
}

/// One mount-table read charges at most 64 new lines per credit and
/// polls the stop between strides: 130 lines in a single chunk take
/// three line strides (64/64/2) with a stop poll between each, so a
/// stop landing mid-table refuses instead of charging the whole
/// table in one unbounded spend.
#[test]
fn mountinfo_reader_polls_between_64_line_strides() {
    let chunk = "1 1 8:1 / / rw - ext4 /dev/root rw\n".repeat(130);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        None
    })
    .unwrap();
    assert_eq!(
        polls, 5,
        "loop-top, two inter-stride, loop-top, publish: {polls}"
    );
}

/// A stop landing between two line strides refuses with only the
/// finished strides charged: tripping on the first inter-stride
/// poll (poll 2) charges the one read plus the first 64 lines.
#[test]
fn mountinfo_reader_stop_between_strides_charges_only_finished_strides() {
    let chunk = "1 1 8:1 / / rw - ext4 /dev/root rw\n".repeat(130);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        (polls == 2).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err().to_string();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(
        budget.work_units_count(),
        65,
        "one read plus the first 64-line stride: {}",
        budget.work_units_count()
    );
}

/// INV-2 visit bound: a stop at the first inter-stride poll must stop
/// the actual newline scan, not just the charging. 129 rows in one
/// chunk, tripping on poll 2, may discover only the first 64
/// terminators while charging 64 row units plus one read unit.
#[test]
fn mountinfo_reader_stop_between_strides_scans_only_finished_strides() {
    reset_reader_scan_counters_for_test();
    let line = "1 1 8:1 / / rw - ext4 /dev/root rw\n";
    let chunk = line.repeat(129);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        (polls == 2).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err().to_string();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(
        budget.work_units_count(),
        65,
        "one read plus the first 64-line stride: {}",
        budget.work_units_count()
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        64,
        "only the finished stride is scanned: {}",
        reader_newlines_scanned_for_test()
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        (line.len() * 64) as u64,
        "only the finished stride bytes are scanned: {}",
        reader_bytes_scanned_for_test()
    );
}

/// INV-2 byte bound: a chunk without newlines cannot scan unbounded
/// for one line credit. 16 KiB with no terminator, tripping on the
/// first byte-stride poll (poll 2), may scan only the first 8 KiB
/// while charging one read plus one byte credit.
#[test]
fn mountinfo_reader_long_line_stops_between_byte_strides() {
    reset_reader_scan_counters_for_test();
    let chunk = vec![b'x'; 16 * 1024];
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let mut polls = 0;
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
        polls += 1;
        (polls == 2).then_some(SCAN_DEADLINE_REASON)
    })
    .unwrap_err().to_string();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert_eq!(
        reader_bytes_scanned_for_test(),
        MOUNTINFO_BYTE_STRIDE as u64,
        "only the first byte stride is scanned: {}",
        reader_bytes_scanned_for_test()
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        0,
        "no terminator in a newline-free chunk"
    );
    assert_eq!(
        budget.work_units_count(),
        2,
        "one read plus the first byte stride: {}",
        budget.work_units_count()
    );
}

/// A line split across chunks counts once: the first chunk's
/// trailing partial is the same line the next chunk continues, so
/// a newline-free continuation ending mid-line adds no new line.
#[test]
fn mountinfo_reader_cross_chunk_partial_counts_once() {
    reset_reader_scan_counters_for_test();
    let mut reader = RecordingReader::new([
        ReaderStep::Bytes(b"ab".to_vec()),
        ReaderStep::Bytes(b"cd".to_vec()),
        ReaderStep::Eof,
    ]);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap(),
        "abcd"
    );
    assert_eq!(
        budget.work_units_count(),
        4,
        "three reads plus the one split line: {}",
        budget.work_units_count()
    );
    assert_eq!(reader_newlines_scanned_for_test(), 0);
    assert_eq!(reader_bytes_scanned_for_test(), 4);
}

/// INV-2 twins: 64 rows resolve in a single line credit with no
/// inter-stride poll; the 65th row opens a second credit with one
/// poll between. Visit counts equal charged rows exactly.
#[test]
fn mountinfo_reader_64_65_row_twins_count_rows_per_credit() {
    let line = "1 1 8:1 / / rw - ext4 /dev/root rw\n";
    for (rows, polls_want, units_want) in [(64, 3, 1 + 64 + 1), (65, 4, 1 + 65 + 1)] {
        reset_reader_scan_counters_for_test();
        let chunk = line.repeat(rows);
        let mut reader =
            RecordingReader::new([ReaderStep::Bytes(chunk.into_bytes()), ReaderStep::Eof]);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| {
            polls += 1;
            None
        })
        .expect("the twin chunk must read");
        assert_eq!(polls, polls_want, "rows: {rows}");
        assert_eq!(budget.work_units_count(), units_want, "rows: {rows}");
        assert_eq!(
            reader_newlines_scanned_for_test(),
            rows as u64,
            "rows: {rows}"
        );
        assert_eq!(
            reader_bytes_scanned_for_test(),
            (line.len() * rows) as u64,
            "rows: {rows}"
        );
    }
}

/// EOF byte-stride twins: a newline-free chunk ending exactly on
/// the 8 KiB boundary still charges its final byte stride (one
/// read, one trailing line, one byte stride, one EOF probe), while
/// the byte below charges no byte stride and the byte above
/// charges its stride in-loop. Sizes and totals are literals.
#[test]
fn mountinfo_reader_eof_byte_stride_twins_charge_the_boundary() {
    for (size, units_want) in [(8191, 3), (8192, 4), (8193, 4)] {
        reset_reader_scan_counters_for_test();
        let chunk = vec![b'x'; size];
        let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk.clone()), ReaderStep::Eof]);
        let mut budget = CaptureWorkBudget::default();
        let table = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None)
            .expect("the twin chunk must read");
        assert_eq!(table.into_bytes(), chunk, "size: {size}");
        assert_eq!(reader_bytes_scanned_for_test(), size as u64, "size: {size}");
        assert_eq!(reader_newlines_scanned_for_test(), 0, "size: {size}");
        assert_eq!(budget.work_units_count(), units_want, "size: {size}");
    }
}

/// The byte-stride bound is 8 KiB literally: the stride twins pin
/// the mechanics, this pins the documented number.
#[test]
fn mountinfo_reader_byte_stride_is_8kib() {
    assert_eq!(MOUNTINFO_BYTE_STRIDE, 8 * 1024);
}

/// INV-2 encoding bound: an invalid byte fails fast instead of
/// reading the whole table and validating it after the last poll.
/// A 1 MiB chunk with an invalid lead byte refuses after its first
/// read instead of charging a full scan.
#[test]
fn mountinfo_reader_invalid_utf8_fails_fast() {
    reset_reader_scan_counters_for_test();
    let mut bytes = vec![b'x'; 1024 * 1024];
    bytes[0] = 0xFF;
    let mut reader = RecordingReader::new([ReaderStep::Bytes(bytes), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None).unwrap_err().to_string();
    assert!(
        error.starts_with("mount table is not valid UTF-8"),
        "invalid bytes refuse as an encoding error: {error}"
    );
    assert!(
        budget.work_units_count() < 10,
        "the encoding refusal precedes the full scan: {}",
        budget.work_units_count()
    );
}

/// Valid multi-byte UTF-8 still reads: the incremental encoding
/// check accepts a mountpoint carrying a two-byte character.
#[test]
fn mountinfo_reader_valid_multibyte_utf8_resolves() {
    reset_reader_scan_counters_for_test();
    let line = "1 1 8:1 / /münt rw - ext4 /dev/root rw\n";
    let mut reader =
        RecordingReader::new([ReaderStep::Bytes(line.as_bytes().to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let table = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None)
        .expect("valid multi-byte UTF-8 must read");
    assert_eq!(table, line);
}

/// A truncated multi-byte sequence at EOF refuses as an encoding
/// error instead of resolving.
#[test]
fn mountinfo_reader_truncated_utf8_at_eof_refuses() {
    reset_reader_scan_counters_for_test();
    let bytes = b"1 1 8:1 / /mnt rw - ext4 /dev/root rw\nabc\xC3".to_vec();
    let mut reader = RecordingReader::new([ReaderStep::Bytes(bytes), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    let error = read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None).unwrap_err().to_string();
    assert!(
        error.starts_with("mount table is not valid UTF-8"),
        "a truncated sequence refuses as an encoding error: {error}"
    );
}

/// The in-loop entry-ceiling precheck stops the actual newline
/// scan, not just the charging: 640 lines past the ceiling refuse
/// after exactly ceiling-plus-one-stride terminators instead of
/// scanning the whole chunk.
#[test]
fn mountinfo_reader_entry_ceiling_stops_the_newline_scan() {
    reset_reader_scan_counters_for_test();
    let mut excess =
        RecordingReader::new([ReaderStep::Bytes(vec![b'\n'; MAX_MOUNTINFO_ENTRIES + 640])]);
    let mut budget = CaptureWorkBudget::default();
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 2 * 1024 * 1024, |_| None).unwrap_err().to_string(),
        MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        (MAX_MOUNTINFO_ENTRIES + MOUNTINFO_STRIDE) as u64,
        "the precheck stops the scan at the first over-ceiling stride: {}",
        reader_newlines_scanned_for_test()
    );
    assert_eq!(
        budget.work_units_count(),
        (MAX_MOUNTINFO_ENTRIES + 1) as u64,
        "one read plus the ceiling lines: {}",
        budget.work_units_count()
    );
}

/// Completing a line stride covers its bytes: 64 short lines plus
/// an 8 KiB newline-free run, with allowance for exactly the read
/// and the lines, scans the whole chunk before the trailing
/// charge refuses. Without the reset the byte stride would fire
/// 2 KiB early and refuse 2 KiB short.
#[test]
fn mountinfo_reader_line_stride_covers_its_bytes() {
    reset_reader_scan_counters_for_test();
    let mut chunk = "x".repeat(31);
    chunk.push('\n');
    let chunk = chunk.repeat(64);
    let mut chunk = chunk.into_bytes();
    chunk.extend_from_slice(&vec![b'y'; 8192]);
    let mut reader = RecordingReader::new([ReaderStep::Bytes(chunk), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(budget.work_ceiling() - 65));
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 1024 * 1024, |_| None).unwrap_err().to_string(),
        WORK_CEILING_REASON
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        64,
        "all line terminators scanned: {}",
        reader_newlines_scanned_for_test()
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        64 * 32 + 8192,
        "lines plus the whole run scanned: {}",
        reader_bytes_scanned_for_test()
    );
}

/// The observer-table resolve behind the examined-mode lower-file arm
/// (`scan_view_examined_mode`'s `LowerProven` re-derivation) strides
/// like every other production resolution: the same key as the
/// unmetered primitive on a live budget, and a loud ceiling refusal
/// once the allowance is spent — one unit of headroom covers the
/// table read's chunk spend, so the line-stride spend refuses.
#[test]
fn observer_table_resolve_refuses_on_an_exhausted_budget() {
    let file = std::fs::File::open("/bin/sh").unwrap();
    let key = crate::discovery::identity::identity_of(&file, &mut CaptureWorkBudget::default())
        .expect("a live budget resolves the observer table");
    let unmetered = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    assert_eq!(
        (key.device_major, key.device_minor, key.inode),
        (
            unmetered.device_major,
            unmetered.device_minor,
            unmetered.inode
        ),
        "the metered resolve binds the same file"
    );

    let mut budget = CaptureWorkBudget::default();
    assert!(budget.charge(budget.work_ceiling() - 1));
    let error = crate::discovery::identity::identity_of(&file, &mut budget).unwrap_err();
    assert_eq!(error, WORK_CEILING_REASON);
    assert_eq!(
        budget.work_units_count(),
        budget.work_ceiling(),
        "the chunk spend lands, the line-stride spend refuses: {}",
        budget.work_units_count()
    );
}

/// The examined-mode lower-file decision threads the caller's budget
/// through the metered resolve: a live budget binds the same file as
/// the unmetered primitive and charges the caller, while a spent
/// allowance refuses loudly with the named gap. A fresh allowance or
/// the unmetered primitive inside the decision succeeds on a spent
/// caller budget instead of refusing.
#[test]
fn lower_proven_key_threads_the_caller_budget() {
    let file = std::fs::File::open("/bin/sh").unwrap();
    let mut budget = CaptureWorkBudget::default();
    let key = lower_proven_key(&file, &mut budget).expect("a live budget binds the lower file");
    let unmetered = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    assert_eq!(
        (key.device.major, key.device.minor, key.inode),
        (
            unmetered.device_major,
            unmetered.device_minor,
            unmetered.inode
        ),
        "the metered lower key binds the same file"
    );
    // fdinfo row, exact-id rows, delegate re-read, table chunk and
    // line reads: a live resolve always charges its caller.
    assert!(
        budget.work_units_count() >= 6,
        "the caller pays for the resolve: {}",
        budget.work_units_count()
    );

    let mut spent = CaptureWorkBudget::default();
    assert!(spent.charge(spent.work_ceiling()));
    let error = lower_proven_key(&file, &mut spent).unwrap_err();
    assert_eq!(
        error,
        format!("lower mapping identity unavailable: {WORK_CEILING_REASON}"),
        "a spent allowance keeps the named gap"
    );
    assert_eq!(spent.work_units_count(), spent.work_ceiling());
}

/// Full-scan fixture for the LowerProven arm: scripted maps over a
/// small real ELF, zeroed memory, an overlayfs held identity matching
/// the maps key, a scripted witness-verdict sequence (held query
/// first, then one per lower candidate), and scripted lower
/// candidates served from real held files.
struct LowerProvenScanFixture {
    maps: Vec<u8>,
    held: MappedFile,
    outcomes: std::collections::VecDeque<WitnessOutcome>,
    candidates: Vec<PathBuf>,
    served: HashMap<PathBuf, File>,
    prove_calls: usize,
}

struct LowerProvenScanMemory;

impl ScanMemory for LowerProvenScanMemory {
    fn read_memory_at(&self, bytes: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        bytes.fill(0);
        Ok(bytes.len())
    }
}

impl ScanIo for LowerProvenScanFixture {
    type Memory = LowerProvenScanMemory;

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
    ) -> std::io::Result<LowerProvenScanMemory> {
        Ok(LowerProvenScanMemory)
    }

    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }

    fn held_identity(&mut self, _file: &File) -> Option<MappedFile> {
        Some(self.held)
    }

    fn range_identity(
        &mut self,
        _: &ProcessView,
        _: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        Ok(Ok(self.held.identity))
    }

    fn prove_original_file_diagnosed(
        &mut self,
        _: &ProcessView,
        _: &File,
        _: &MappedFile,
        _: ObjectKey,
        _: (u64, u64),
        _: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        self.prove_calls += 1;
        self.outcomes
            .pop_front()
            .expect("one scripted verdict per witness query")
    }

    fn lower_candidates(
        &mut self,
        _: &ProcessView,
        _: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        Ok(self.candidates.clone())
    }

    fn open_lower_candidate(
        &mut self,
        _: &ProcessView,
        candidate: &Path,
        _: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        self.served
            .get(candidate)
            .and_then(|file| file.try_clone().ok())
            .ok_or_else(|| format!("unscripted lower candidate {}", candidate.display()))
    }
}

/// Drive one full deep scan over the LowerProven fixture and return
/// the outcome, the maps key, the witness query count, and the
/// caller-budget work delta. The provider file at
/// `dir/libprov.so` must already exist (one write per test keeps
/// pins stable across the compared scans).
fn scan_lower_proven_provider(
    dir: &tempfile::TempDir,
    outcomes: Vec<WitnessOutcome>,
    candidates: Vec<PathBuf>,
    served: HashMap<PathBuf, File>,
) -> (ScanOutcome, ObjectKey, usize, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let so_path = dir.path().join("libprov.so");
    let view =
        ProcessView::open(ProcessViewId(702), std::process::id()).expect("the test process opens");
    let key_file = std::fs::File::open(&so_path).expect("the fixture provider opens");
    let mut mounts = MountTableCache::default();
    let mut key_budget = CaptureWorkBudget::default();
    let key = crate::discovery::identity::retained_object_key_cached(
        &view,
        &key_file,
        &mut mounts,
        &mut key_budget,
    )
    .expect("the fixture key resolves");
    let (major, minor, ino) = (key.device.major, key.device.minor, key.inode);
    let maps = format!(
        "7f1000000000-7f1000001000 r-xp 00000000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000001000-7f1000002000 r--p 00001000 {major:02x}:{minor:02x} {ino} {}\n\
             7f1000002000-7f1000003000 rw-p 00002000 {major:02x}:{minor:02x} {ino} {}\n",
        so_path.display(),
        so_path.display(),
        so_path.display(),
    );
    let meta = std::fs::metadata(&so_path).expect("the fixture provider stats");
    let held = MappedFile {
        identity: crate::discovery::identity::FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        fs_magic: Some(K1_RED_OVERLAY_MAGIC),
    };
    let mut fixture = LowerProvenScanFixture {
        maps: maps.into_bytes(),
        held,
        outcomes: outcomes.into(),
        candidates,
        served,
        prove_calls: 0,
    };
    let mut budget = CaptureWorkBudget::default();
    let hooks = HookRegistry::builtin();
    let (outcome, _, _, _) = scan_view_with_examined(
        &ScanRequest {
            pid: view.pid(),
            hints: std::slice::from_ref(&so_path),
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
        true,
    )
    .expect("the scan must complete, not error");
    let prove_calls = fixture.prove_calls;
    (outcome, key, prove_calls, budget.work_units_count())
}

/// The real LowerProven arm threads the scan's budget through the
/// metered lower resolve: a Held scan and a LowerProven scan over
/// identical fixtures differ by exactly one direct lower-resolve
/// charge on the caller budget, and the LowerProven scan carries
/// no lower-identity gap. A fresh allowance or the unmetered
/// primitive at either the helper or the scan call site charges
/// the caller nothing for the resolve, collapsing the difference
/// to zero.
#[test]
fn examined_scan_lower_proven_arm_threads_the_caller_budget() {
    let dir = tempfile::tempdir().unwrap();
    let so_path = dir.path().join("libprov.so");
    let exe = std::fs::read("/bin/true").expect("a small system ELF reads");
    std::fs::write(&so_path, &exe).expect("the fixture provider writes");

    // One direct lower-resolve charge on this host's live mount table.
    let lower_file = std::fs::File::open(&so_path).unwrap();
    let mut resolve_budget = CaptureWorkBudget::default();
    let lower_key = lower_proven_key(&lower_file, &mut resolve_budget)
        .expect("a live budget binds the lower file");
    let resolve_cost = resolve_budget.work_units_count();
    assert!(
        resolve_cost >= 6,
        "a live resolve charges its caller: {resolve_cost}"
    );

    // Held scan: the witness proves the held file; no lower resolve.
    let (_held_outcome, held_key, held_queries, held_delta) = scan_lower_proven_provider(
        &dir,
        vec![WitnessOutcome {
            verdict: WitnessVerdict::SameFile,
            diagnosis: None,
        }],
        Vec::new(),
        HashMap::new(),
    );
    assert_eq!(held_queries, 1, "the held query runs once");
    assert_eq!(lower_key, held_key, "the lower key equals the maps key");

    // LowerProven scan: other-file held verdict, same-file lower verdict.
    let (lower_outcome, lower_maps_key, lower_queries, lower_delta) = scan_lower_proven_provider(
        &dir,
        vec![
            WitnessOutcome {
                verdict: WitnessVerdict::OtherFile,
                diagnosis: None,
            },
            WitnessOutcome {
                verdict: WitnessVerdict::SameFile,
                diagnosis: None,
            },
        ],
        vec![so_path.clone()],
        HashMap::from([(so_path, lower_file.try_clone().unwrap())]),
    );
    assert_eq!(lower_queries, 2, "held plus lower queries run");
    assert_eq!(
        lower_key, lower_maps_key,
        "the lower key equals the maps key"
    );
    assert!(
        lower_outcome.skipped().iter().all(|skip| !skip
            .reason
            .starts_with("lower mapping identity unavailable")),
        "a live resolve keeps no lower gap: {:?}",
        lower_outcome.skipped()
    );
    assert_eq!(
        lower_delta - held_delta,
        resolve_cost,
        "the scan pays exactly one lower resolve on its own budget \
             (held {held_delta}, lower {lower_delta}, direct {resolve_cost})"
    );
}

/// The real LowerProven arm resolves the proven lower FD, not the
/// stale upper file: with distinct upper and lower files, the
/// scan's lower resolve binds the lower file's identity. The
/// charge-delta twin above cannot see a wrong-FD swap (same file,
/// same charge), so this pins the descriptor instead of the cost —
/// and asserts no cross-read cost equality, staying immune to
/// mount-table churn.
#[test]
fn examined_scan_lower_proven_arm_resolves_the_proven_lower_file() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let upper_path = dir.path().join("libprov.so");
    let lower_path = dir.path().join("liblower.so");
    let exe = std::fs::read("/bin/true").expect("a small system ELF reads");
    std::fs::write(&upper_path, &exe).expect("the upper provider writes");
    std::fs::write(&lower_path, &exe).expect("the lower provider writes");
    let upper_id = {
        let meta = std::fs::metadata(&upper_path).expect("the upper provider stats");
        (meta.dev(), meta.ino())
    };
    let lower_file = std::fs::File::open(&lower_path).unwrap();
    let lower_id = {
        let meta = lower_file.metadata().expect("the lower provider stats");
        (meta.dev(), meta.ino())
    };
    assert_ne!(upper_id, lower_id, "the twin files are distinct objects");

    reset_lower_proven_resolved_for_test();
    let (lower_outcome, _, lower_queries, _) = scan_lower_proven_provider(
        &dir,
        vec![
            WitnessOutcome {
                verdict: WitnessVerdict::OtherFile,
                diagnosis: None,
            },
            WitnessOutcome {
                verdict: WitnessVerdict::SameFile,
                diagnosis: None,
            },
        ],
        vec![lower_path.clone()],
        HashMap::from([(lower_path, lower_file.try_clone().unwrap())]),
    );
    assert_eq!(lower_queries, 2, "held plus lower queries run");
    assert_eq!(
        lower_proven_resolved_for_test(),
        Some(lower_id),
        "the arm resolves the proven lower file"
    );
    assert_ne!(
        lower_proven_resolved_for_test(),
        Some(upper_id),
        "the stale upper file is never resolved"
    );
    assert!(
        lower_outcome.skipped().iter().all(|skip| !skip
            .reason
            .starts_with("lower mapping identity unavailable")),
        "a live resolve keeps no lower gap: {:?}",
        lower_outcome.skipped()
    );
}
