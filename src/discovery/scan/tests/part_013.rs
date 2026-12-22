
/// Indicative wall time per 1,000 maps reads, fresh vs reused buffers
/// (a criterion-free loop, not a benchmark; run single-threaded:
/// `test -- --ignored maps_reuse_timing --test-threads=1 --nocapture`).
#[test]
#[ignore = "manual: indicative maps-reuse timing loop, no pass/fail bar; run by hand single-threaded"]
fn maps_reuse_timing_per_thousand_reads() {
    use std::io::Cursor;
    use std::time::Instant;

    let line: &[u8] = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 12345 /opt/p.so\n";
    let input = line.repeat(40);
    let fresh_once = || {
        let mut budget = CaptureWorkBudget::default();
        let (bytes, _) = read_maps_with_limits(
            Cursor::new(input.as_slice()),
            &mut budget,
            MAX_MAPS_BYTES,
            MAX_MAP_ENTRIES,
            64 * 1024,
            || Some(0),
        )
        .unwrap();
        assert_eq!(bytes.len(), input.len());
    };
    fresh_once();
    let start = Instant::now();
    for _ in 0..1000 {
        fresh_once();
    }
    let fresh = start.elapsed();

    let mut bufs = MapsReadBuffers::default();
    let start = Instant::now();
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
    let reused = start.elapsed();

    println!(
        "fresh per 1000 reads: {fresh:?} ({:.1} ns/read)",
        fresh.as_nanos() as f64 / 1000.0
    );
    println!(
        "reused per 1000 reads: {reused:?} ({:.1} ns/read)",
        reused.as_nanos() as f64 / 1000.0
    );
}

#[derive(Debug)]
enum ReaderStep {
    Bytes(Vec<u8>),
    Error(std::io::ErrorKind),
    Eof,
}

#[derive(Debug)]
struct RecordingReader {
    steps: std::collections::VecDeque<ReaderStep>,
    requests: Vec<usize>,
}

impl RecordingReader {
    fn new(steps: impl IntoIterator<Item = ReaderStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            requests: Vec::new(),
        }
    }
}

impl Read for &mut RecordingReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.requests.push(buffer.len());
        match self.steps.pop_front().unwrap_or(ReaderStep::Eof) {
            ReaderStep::Bytes(bytes) => {
                assert!(bytes.len() <= buffer.len());
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            ReaderStep::Error(kind) => Err(std::io::Error::from(kind)),
            ReaderStep::Eof => Ok(0),
        }
    }
}

/// The learned-pin retry total covers one full per-operation
/// proof allowance per bounded re-proof operation: the mountinfo
/// table cap plus the per-operation allowance the pin-time maps
/// probe actually reads under (not the ordinary maps scanner's
/// byte cap) plus EOF-lookahead margin. Every pass then offers
/// each operation the same range as the initial pass, so the
/// shared total never binds before the per-operation caps and a
/// retry never cuts a proof the initial pin completes.
#[test]
fn learned_retry_total_covers_each_operation_proof_range() {
    assert_eq!(
        LEARNED_RETRY_TOTAL_IO_BYTES,
        MAX_MOUNTINFO_BYTES
            .saturating_add(ScanLimits::default().per_object_bytes)
            .saturating_add(READ_CHUNK as u64),
        "the retry total derives from the caps its operations use"
    );
}

#[test]
fn mountinfo_reader_proves_eof_at_the_exact_byte_cap_and_refuses_excess() {
    let mut exact = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 5,
    });
    assert_eq!(
        read_mountinfo_with(&mut exact, &mut budget, 8, |_| None).unwrap(),
        "abc\n"
    );
    assert_eq!(exact.requests, [5, 1], "the final request is EOF lookahead");
    assert_eq!(budget.attempted_io_bytes(), 4);

    // The per-object leg binds the table: one byte past it refuses
    // with the excess byte charged (controller ruling 18:58, A —
    // the bound is min(per_object, 64 MiB), never raised).
    let mut excess = RecordingReader::new([ReaderStep::Bytes(b"abc\nx".to_vec())]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 4,
        total_bytes: 5,
    });
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 8, |_| None).unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    assert_eq!(excess.requests, [5]);
    assert_eq!(budget.attempted_io_bytes(), 5, "the excess byte is charged");

    // Past the absolute byte cap, the read refuses with the excess
    // byte charged. Eight full 8 MiB reads fill the cap; the ninth
    // single byte trips it.
    let mut steps = Vec::new();
    for _ in 0..8 {
        steps.push(ReaderStep::Bytes(vec![b'x'; 8 << 20]));
    }
    steps.push(ReaderStep::Bytes(vec![b'x'; 1]));
    let mut excess = RecordingReader::new(steps);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    assert_eq!(
        read_mountinfo_with(&mut excess, &mut budget, 8 << 20, |_| None).unwrap_err(),
        MOUNTINFO_CEILING_REASON
    );
    let mut want_requests = vec![8 << 20; 8];
    want_requests.push(1);
    assert_eq!(excess.requests, want_requests, "the 9-read shape is exact");
    assert_eq!(
        budget.attempted_io_bytes(),
        MAX_MOUNTINFO_BYTES + 1,
        "the excess byte is charged"
    );
    assert_eq!(
        excess.requests,
        [vec![8 << 20; 8], vec![1]].concat(),
        "eight full reads fill the absolute cap and the ninth probes one byte"
    );
}

/// Twin (A): a zero per-object leg admits nothing — the mountinfo
/// read refuses with the ceiling reason without reading.
/// Serves a byte stream in whatever request sizes the reader asks
/// for, recording each request (a file position that persists across
/// passes, like a parked table fd).
struct StreamReader {
    data: Vec<u8>,
    at: usize,
    requests: Vec<usize>,
}

impl Read for &mut StreamReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.requests.push(buffer.len());
        let read = buffer.len().min(self.data.len() - self.at);
        buffer[..read].copy_from_slice(&self.data[self.at..self.at + read]);
        self.at += read;
        Ok(read)
    }
}

/// Resumable twin of the per-object leg (INV-2): a table larger than
/// the leg parks after the leg plus its probe byte, resumes from the
/// parked bytes each pass, and converges to the one-shot table. Each
/// pass's typed record is (requests, attempted bytes, parked bytes,
/// line work) and the whole table is exact.
#[test]
fn mountinfo_resumable_reader_parks_each_pass_and_converges_to_the_one_shot_table() {
    let table: Vec<u8> = (0..5)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    assert_eq!(table.len(), 85, "five 17-byte rows");
    let roomy = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut reference = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let one_shot = read_mountinfo_with(
        &mut reference,
        &mut CaptureWorkBudget::new(roomy),
        8,
        |_| None,
    )
    .unwrap();
    let mut reader = StreamReader {
        data: table,
        at: 0,
        requests: Vec::new(),
    };
    let mut progress = MountinfoProgress::default();
    let mut passes = Vec::new();
    let text = loop {
        assert!(passes.len() < 8, "the read converges: {passes:?}");
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 16,
            total_bytes: u64::MAX,
        });
        reader.requests.clear();
        let step =
            read_mountinfo_resumable_with(&mut reader, &mut budget, 8, |_| None, &mut progress)
                .unwrap();
        let line_work = budget.work_units_count() - reader.requests.len() as u64;
        passes.push((
            reader.requests.clone(),
            budget.attempted_io_bytes(),
            progress.bytes_read(),
            line_work,
        ));
        match step {
            MountinfoStep::Complete(text) => break text,
            MountinfoStep::LegReached => {}
            MountinfoStep::Stopped(reason) => panic!("a roomy pass never stops: {reason}"),
        }
    };
    assert_eq!(
        text, one_shot,
        "the resumed table equals the one-shot table"
    );
    assert_eq!(
        passes,
        vec![
            (vec![8, 8, 1], 17, 17, 1),
            (vec![8, 8, 1], 17, 34, 1),
            (vec![8, 8, 1], 17, 51, 1),
            (vec![8, 8, 1], 17, 68, 1),
            (vec![8, 8, 1], 17, 85, 1),
            (vec![8], 0, 0, 0),
        ],
        "each pass reads its leg plus one probe byte and parks"
    );
}

/// Healable-stop class (INV-2, controller ruling N4): a resumable pass
/// cut short by its budget keeps every byte the fd returned and stops
/// with a typed [`MountinfoStep::Stopped`]; a roomy next pass resumes
/// from those bytes and converges to the whole table. One site per
/// stop: the I/O ceiling, the deadline, the read's work charge and the
/// line-work charge after a read. Each record is (step, parked bytes,
/// line work) and the resumed text is exact.
#[test]
fn mountinfo_resumable_reader_keeps_its_progress_across_every_healable_stop() {
    let table: Vec<u8> = (0..5)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let stopped = |step: MountinfoStep| match step {
        MountinfoStep::Stopped(reason) => reason,
        other => panic!("a healable stop parks, never {other:?}"),
    };
    // (site, pass-1 budget, pass-1 deadline trip on call N, expected
    // reason, parked bytes after pass 1, line work charged in pass 1)
    let io_budget = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: 10,
        })
    };
    let work_budget = |ceiling| {
        let mut budget = roomy();
        budget.set_work_ceiling_for_test(ceiling);
        budget
    };
    type Site = (
        &'static str,
        CaptureWorkBudget,
        Option<u32>,
        &'static str,
        u64,
        u64,
    );
    let sites: Vec<Site> = vec![
        ("io ceiling", io_budget(), None, IO_CEILING_REASON, 10, 1),
        ("deadline", roomy(), Some(2), SCAN_DEADLINE_REASON, 8, 1),
        (
            "read charge",
            work_budget(0),
            None,
            WORK_CEILING_REASON,
            0,
            0,
        ),
        (
            "line charge",
            work_budget(1),
            None,
            WORK_CEILING_REASON,
            8,
            0,
        ),
    ];
    for (site, mut budget, trip, reason, parked, line_work) in sites {
        let mut reader = StreamReader {
            data: table.clone(),
            at: 0,
            requests: Vec::new(),
        };
        let mut progress = MountinfoProgress::default();
        let mut calls = 0u32;
        let step = read_mountinfo_resumable_with(
            &mut reader,
            &mut budget,
            8,
            |_| {
                calls += 1;
                (trip == Some(calls)).then_some(SCAN_DEADLINE_REASON)
            },
            &mut progress,
        )
        .unwrap_or_else(|error| panic!("{site}: a healable stop never refuses: {error}"));
        let work = budget.work_units_count();
        let reads = reader.requests.len() as u64;
        assert_eq!(
            (
                stopped(step).as_str(),
                progress.bytes_read(),
                work.saturating_sub(reads)
            ),
            (reason, parked, line_work),
            "{site}: pass 1 stops, keeps its bytes and charges its lines"
        );
        assert_eq!(reader.at as u64, parked, "{site}: every byte read is kept");
        let mut resume = roomy();
        reader.requests.clear();
        let step =
            read_mountinfo_resumable_with(&mut reader, &mut resume, 8, |_| None, &mut progress)
                .unwrap();
        let resumed_lines = resume.work_units_count() - reader.requests.len() as u64;
        assert_eq!(
            step,
            MountinfoStep::Complete(String::from_utf8(table.clone()).unwrap()),
            "{site}: the resumed read is the whole table, no byte skipped or repeated"
        );
        assert_eq!(
            line_work + resumed_lines,
            5,
            "{site}: every line is charged exactly once across the passes"
        );
    }
}

/// The owed-line site at EOF: a stop that hits the line charge on the
/// final chunk leaves those lines owed, and the resuming pass, which
/// reads only EOF, charges them before it publishes the table.
#[test]
fn mountinfo_resumable_reader_charges_owed_lines_at_eof() {
    let table = b"00 1 8:1 / /m rw\n".to_vec();
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(1);
    let mut progress = MountinfoProgress::default();
    let step = read_mountinfo_resumable_with(&mut reader, &mut budget, 64, |_| None, &mut progress)
        .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(WORK_CEILING_REASON.into()));
    assert_eq!(progress.bytes_read(), table.len() as u64);
    assert_eq!(
        (
            progress.newline_count,
            progress.observed_lines,
            progress.pending_lines,
            progress.chunk_newlines,
            progress.lines_charged,
        ),
        (1, 0, 1, 0, 0),
        "a failed drain folds its scanned newline and parks the uncharged line"
    );
    let mut resume = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    reader.requests.clear();
    let step = read_mountinfo_resumable_with(&mut reader, &mut resume, 64, |_| None, &mut progress)
        .unwrap();
    assert_eq!(reader.requests, vec![64], "the resume reads only EOF");
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap())
    );
    assert_eq!(
        resume.work_units_count(),
        2,
        "one read charge plus the one owed line"
    );
}

/// A drain stopped inside its remainder strides folds the paid
/// charges and every scanned newline, parks the uncharged remainder
/// and the byte meter untouched, and reports the stop: seventy
/// counted lines under a 64 ceiling pay one stride and owe six.
#[test]
fn mountinfo_drain_folds_paid_charges_when_its_strides_stop() {
    let mut progress = MountinfoProgress {
        table: b"a\n".to_vec(),
        observed_lines: 0,
        newline_count: 0,
        encoding: MountinfoUtf8::default(),
        scanned: 2,
        pending_lines: 70,
        byte_stride_used: 8000,
        lines_charged: 0,
        chunk_newlines: 70,
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(64);
    let outcome = drain_mountinfo_segment(
        &mut progress,
        &mut budget,
        &|reason: &str| Ok(MountinfoStep::Stopped(reason.to_string())),
        MountinfoBound::Resumable,
        u64::MAX,
        0,
        MAX_MOUNTINFO_BYTES,
    );
    assert_eq!(
        outcome,
        std::ops::ControlFlow::Break(Ok(MountinfoStep::Stopped(WORK_CEILING_REASON.into())))
    );
    assert_eq!(
        (
            progress.newline_count,
            progress.observed_lines,
            progress.pending_lines,
            progress.chunk_newlines,
            progress.lines_charged,
        ),
        (70, 64, 6, 0, 0),
        "the paid stride folds, the six owed lines park"
    );
    assert_eq!(
        progress.byte_stride_used, 8000,
        "the stop fold keeps the byte meter for the resume"
    );
}

/// The mid-chunk stop (INV-2): a deadline landing inside the scan —
/// past the first 64-line stride — parks with the scan cursor behind
/// the table end; the resume scans the parked tail from the cursor and
/// converges byte-exact, charging every line exactly once. The byte at
/// the stop point starts a two-byte sequence, so the resume must
/// re-validate the boundary byte from the cursor state, not
/// double-step a split sequence.
#[test]
fn mountinfo_resumable_reader_stops_mid_chunk_and_resumes_byte_exact() {
    let mut table: Vec<u8> = (0..64)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    assert_eq!(table.len(), 64 * 17, "sixty-four 17-byte rows");
    table.extend_from_slice("é4 1 8:1 / /m rw\n".as_bytes());
    table.extend((65..70).flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes()));
    assert_eq!(
        table.len(),
        64 * 17 + 18 + 5 * 17,
        "the two-byte row adds one"
    );
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = roomy();
    let mut progress = MountinfoProgress::default();
    reset_reader_scan_counters_for_test();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        2048,
        |_| {
            calls += 1;
            // Call 1 is the pre-read poll; call 2 is the poll after
            // the first 64-line stride spend, mid-scan.
            (calls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(
        reader.requests,
        vec![2048],
        "pass 1 reads the whole table at once"
    );
    assert_eq!(progress.table.len(), table.len(), "every byte read is kept");
    assert_eq!(
        progress.scanned,
        64 * 17,
        "the cursor parks right past the 64th newline"
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        64 * 17,
        "the scan stops before looking past the stride boundary"
    );
    assert_eq!(
        reader_newlines_scanned_for_test(),
        64,
        "exactly the first stride of newlines is scanned"
    );
    assert_eq!(
        budget.work_units_count() - reader.requests.len() as u64,
        64,
        "pass 1 charges the read plus the one completed stride"
    );
    let mut resume = roomy();
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 2048, |_| None, &mut progress)
            .unwrap();
    assert_eq!(reader.requests, vec![2048], "the resume reads only EOF");
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table, no byte skipped or repeated"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        6,
        "the resume charges exactly the six tail lines"
    );
}

/// The byte-stride twin (INV-2): a newline-free table crosses two
/// 8 KiB byte strides; a deadline at the first stride's poll parks
/// with the cursor exactly at the boundary, and the resume pays the
/// second stride plus the trailing partial — two byte units and one
/// line unit, each exactly once.
#[test]
fn mountinfo_byte_stride_stops_and_resumes_with_exact_work() {
    let table = vec![b'a'; 20_000];
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = roomy();
    let mut progress = MountinfoProgress::default();
    reset_reader_scan_counters_for_test();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        20_000,
        |_| {
            calls += 1;
            // Call 1 is the pre-read poll; call 2 is the poll after
            // the first 8 KiB byte-stride spend, mid-scan.
            (calls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(progress.table.len(), table.len(), "every byte read is kept");
    assert_eq!(
        progress.scanned, 8192,
        "the cursor parks exactly at the byte-stride boundary"
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        8192,
        "the scan stops before looking past the boundary"
    );
    assert_eq!(
        budget.work_units_count() - reader.requests.len() as u64,
        1,
        "pass 1 charges the read plus the one completed byte stride"
    );
    let mut resume = roomy();
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 20_000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(reader.requests, vec![20_000], "the resume reads only EOF");
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table, no byte skipped or repeated"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        2,
        "the resume charges exactly the second byte stride and the trailing partial"
    );
}

/// The byte meter resets at each segment fold: across two 10000-byte
/// reads the second stride fires 8192 bytes into the second segment
/// (absolute 18192), not 8192 bytes after the first stride. A stop
/// there parks the cursor at the folded position.
#[test]
fn mountinfo_byte_meter_resets_at_each_segment_fold() {
    let table = vec![b'a'; 20_000];
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = roomy();
    let mut progress = MountinfoProgress::default();
    reset_reader_scan_counters_for_test();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        10_000,
        |_| {
            calls += 1;
            // Calls 1-3 are the pre-read polls and the first
            // segment's byte-stride poll; call 4 is the second
            // segment's byte-stride poll.
            (calls == 4).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(
        progress.scanned,
        10_000 + 8192,
        "the second stride fires 8192 bytes into its own segment"
    );
    assert_eq!(
        reader_bytes_scanned_for_test(),
        10_000 + 8192,
        "the scan stops at the folded boundary"
    );
    assert_eq!(
        budget.work_units_count() - reader.requests.len() as u64,
        3,
        "pass 1 charges two byte strides and the first segment's trailing"
    );
    let mut resume = roomy();
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 10_000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        0,
        "the resume charges nothing new: every stride already folded"
    );
}

/// The byte meter persists across a stop: a drain stopped on its
/// trailing spend parks 8000 metered bytes, and the resume fires
/// its byte stride 192 bytes into the fresh segment (absolute
/// 8192) instead of missing it.
#[test]
fn mountinfo_byte_meter_persists_across_a_stop() {
    let table = vec![b'a'; 8200];
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(1);
    let mut progress = MountinfoProgress::default();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut budget, 8000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(WORK_CEILING_REASON.into()));
    assert_eq!(
        (progress.scanned, progress.table.len()),
        (8000, 8000),
        "the failed trailing spend parks a fully scanned segment"
    );
    let mut resume = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    reader.requests.clear();
    let step =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 8000, |_| None, &mut progress)
            .unwrap();
    assert_eq!(
        step,
        MountinfoStep::Complete(String::from_utf8(table).unwrap()),
        "the resumed read is the whole table"
    );
    assert_eq!(
        resume.work_units_count() - reader.requests.len() as u64,
        2,
        "the trailing partial plus the one persisted-meter byte stride"
    );
}

/// Invalid bytes past a mid-chunk stop refuse on resume at their exact
/// position: the parked tail is never published unvalidated.
#[test]
fn mountinfo_resumable_reader_refuses_invalid_utf8_after_a_mid_chunk_stop() {
    let mut table: Vec<u8> = (0..70)
        .flat_map(|line| format!("{line:02} 1 8:1 / /m rw\n").into_bytes())
        .collect();
    assert_eq!(table.len(), 70 * 17);
    table[1150] = 0xFF;
    let mut reader = StreamReader {
        data: table.clone(),
        at: 0,
        requests: Vec::new(),
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut progress = MountinfoProgress::default();
    let mut calls = 0u32;
    let step = read_mountinfo_resumable_with(
        &mut reader,
        &mut budget,
        2048,
        |_| {
            calls += 1;
            (calls == 2).then_some(SCAN_DEADLINE_REASON)
        },
        &mut progress,
    )
    .unwrap();
    assert_eq!(step, MountinfoStep::Stopped(SCAN_DEADLINE_REASON.into()));
    assert_eq!(
        progress.scanned,
        64 * 17,
        "pass 1 stops before the invalid byte"
    );
    let mut resume = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let error =
        read_mountinfo_resumable_with(&mut reader, &mut resume, 2048, |_| None, &mut progress)
            .unwrap_err();
    assert_eq!(
        error,
        "mount table is not valid UTF-8: invalid sequence at byte 1150"
    );
}

/// One-shot reads keep their budget stops as errors (the healable
/// typed stop is resumable-only), so the one-shot shape is unchanged.
#[test]
fn mountinfo_one_shot_reader_keeps_budget_stops_as_errors() {
    let mut reader = RecordingReader::new([ReaderStep::Bytes(b"abc\n".to_vec()), ReaderStep::Eof]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    budget.set_work_ceiling_for_test(0);
    assert_eq!(
        read_mountinfo_with(&mut reader, &mut budget, 8, |_| None).unwrap_err(),
        WORK_CEILING_REASON
    );
}

/// Terminal-stop class (finding 5): only the controller-named healable
/// stops (deadline, I/O ceiling, work ceiling — ruling N4) park as
/// [`MountinfoStep::Stopped`]; every other stop refuses with its
/// reason, so a terminal stop never holds the slot across passes.
#[test]
fn mountinfo_resumable_reader_refuses_non_healable_stops() {
    let table = b"00 1 8:1 / /m rw\n".to_vec();
    let roomy = || {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        })
    };
    // (site, latched stop, deadline-trip reason)
    let sites: [(&str, Option<&'static str>, Option<&'static str>); 3] = [
        ("collection stop", Some(COLLECTION_STOP_REASON), None),
        ("clock stop", None, Some(SCAN_CLOCK_REASON)),
        ("table-window stop", Some(TABLE_WINDOW_CEILING_REASON), None),
    ];
    for (site, latched, trip) in sites {
        let mut reader = StreamReader {
            data: table.clone(),
            at: 0,
            requests: Vec::new(),
        };
        let mut budget = roomy();
        if let Some(latched) = latched {
            budget.pass_owner().set_scan_stop(latched);
        }
        let mut progress = MountinfoProgress::default();
        let mut calls = 0u32;
        let error = read_mountinfo_resumable_with(
            &mut reader,
            &mut budget,
            64,
            |_| {
                calls += 1;
                (trip.is_some() && calls == 1).then(|| trip.unwrap_or("unreachable"))
            },
            &mut progress,
        )
        .unwrap_err();
        assert_eq!(
            error,
            latched.or(trip).unwrap_or("unreachable"),
            "{site}: a non-healable stop refuses with its reason"
        );
        assert_eq!(
            progress.bytes_read(),
            0,
            "{site}: a refused stop keeps no bytes"
        );
    }
}
