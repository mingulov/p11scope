
/// The replay path files the absence row only for proven-complete
/// cursors: pass one withholds, pass two confirms (row), pass three
/// replays the confirmed absence and the row stands. Guards that the
/// resume-proof rules never silence a proven replay.
#[test]
fn confirmed_empty_replay_keeps_its_row() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert!(!first.modules()[0].tables_scan_finished);
    assert!(
        first
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains(NO_TABLE_FOUND_MARKER))
    );
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(second.modules()[0].tables_scan_finished);
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirming pass files its row: {:?}",
        second.skipped()
    );
    let (third, _) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    assert!(
        third.modules()[0].tables.is_empty(),
        "the replayed absence stays empty"
    );
    assert!(
        third.modules()[0].tables_scan_finished,
        "the replayed cursor stays finished"
    );
    assert!(
        third
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the replayed absence keeps its row: {:?}",
        third.skipped()
    );
}

/// A metadata-only scan inventories without reading target memory:
/// its modules carry no tables and claim no decode attempt.
#[test]
fn metadata_only_scan_claims_no_decode_attempt() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let view = ProcessView::open(fixture.view.id(), fixture.view.pid()).unwrap();
    let hooks = HookRegistry::builtin();
    let hints = [fixture.path.clone()];
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = scan_process_view_with_io_mode(
        &ScanRequest {
            pid: view.pid(),
            hints: &hints,
            hooks: &hooks,
        },
        &view,
        &mut budget,
        &mut fixture,
        false,
    )
    .unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables.is_empty(),
        "no memory read decodes no tables"
    );
    assert!(
        !outcome.modules()[0].table_decode_attempted,
        "metadata-only inventory claims no table decode attempt: {:?}",
        outcome.modules()[0]
    );
}

/// A mem-open failure keeps the object inventory but claims no
/// decode attempt: the outcome is Unavailable with unattempted
/// modules and the mem row naming the failure.
#[test]
fn mem_open_failure_claims_no_decode_attempt() {
    let mut fixture = BracketFixture::new(8, false);
    fixture.fail_mem_open = true;
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = fixture.run(&mut budget).unwrap();
    assert!(
        matches!(outcome, ScanOutcome::Unavailable { .. }),
        "a refused mem open reports Unavailable"
    );
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        !outcome.modules()[0].table_decode_attempted,
        "an unreadable-memory module claims no table decode attempt: {:?}",
        outcome.modules()[0]
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject.contains("/proc/") && skip.subject.contains("/mem")),
        "the mem failure is still named loudly: {:?}",
        outcome.skipped()
    );
}

/// A validated complete cursor re-emits its decode without
/// re-sweeping, but the re-emit carries the attempt the completed
/// decode proved (exempt replays file no scan row, so the backstop
/// needs the carried bit).
#[test]
fn complete_cursor_replay_carries_the_decode_attempt() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (_, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let (_, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let (third, _) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    assert!(
        third.modules()[0].tables_scan_finished,
        "the third pass replays the completed cursor"
    );
    assert!(
        third.modules()[0].table_decode_attempted,
        "the replay carries the attempt its completed decode proved: {:?}",
        third.modules()[0]
    );
}

/// A deferred first sighting re-proves its partial prefix: pass one
/// exhausts its per-object leg partway (empty, unfinished, no row);
/// pass two keeps advancing (lazy re-proof: a mid-advance pass never
/// stalls for its owed prefix), so the absence stays unproven; pass
/// three finds its resumed frontier at the region end, re-sweeps
/// from word zero to re-prove the prefix it read pre-proof, then
/// completes the confirmed absence. Only the unproven prefix is ever
/// re-walked.
#[test]
fn deferred_first_sighting_reproves_its_partial_prefix() {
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
        "the layout stays empty"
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
    assert!(
        third.modules()[0].tables.is_empty(),
        "the layout stays empty"
    );
    assert!(
        third.modules()[0].tables_scan_finished,
        "the re-proven pass completes the confirmed absence"
    );
    assert!(
        third
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
        "the confirmed absence files its row: {:?}",
        third.skipped()
    );
    assert_eq!(
        carried.cursor_counts().unfinished,
        0,
        "the confirmed decode converges"
    );
}

/// A clean scan leaves the decode unstopped: the roomy fixture decode is
/// unstopped, unexhausted and unrefused, so the backstop stop
/// verdict stays clear.
#[test]
fn clean_scan_leaves_the_decode_unstopped() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "the roomy scan finishes"
    );
    assert!(
        !outcome.modules()[0].tables_decode_stopped,
        "a clean decode leaves the backstop stop verdict clear"
    );
}

/// An I/O-exhausted scan marks the decode stopped: the tight
/// per-object leg stops the mapping read short, so the module
/// keeps its short row and the backstop owes it no row.
#[test]
fn io_exhausted_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: 0x2000 + 0x80,
        total_bytes: u64::MAX,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "the tight scan stays unfinished"
    );
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "an exhausted decode sets the backstop stop verdict"
    );
}

/// A short-read scan marks the decode stopped through truncation
/// alone: the hole fails the data read with no exhaustion, stop
/// or refusal, and the partial snapshot is bounded evidence.
#[test]
fn short_read_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, false);
    fixture.hole = Some((0x4000, 0x5000));
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == fixture.path.display().to_string()
                && scan_skip_truncates(&skip.reason)),
        "the hole files a truncating short row: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == IO_CEILING_REASON),
        "no exhaustion shares the blame: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "a short-read decode sets the backstop stop verdict"
    );
}

/// A refused scan marks the decode stopped through the refusal
/// alone: saturated table candidates refuse the populated
/// module's decode with no exhaustion, short read or stop.
#[test]
fn refused_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, true);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    saturate_table_candidates(&mut budget, MAX_TABLE_CANDIDATES);
    let outcome = fixture.run(&mut budget).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject == fixture.path.display().to_string()
                && skip.reason.contains("provider file was not decoded")),
        "the refusal files its ceiling row: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.skipped().iter().any(
            |skip| skip.reason == IO_CEILING_REASON || skip.reason.contains("partial snapshot")
        ),
        "no exhaustion or short read shares the blame: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "a refused decode sets the backstop stop verdict"
    );
}

/// A window-stopped scan marks the decode stopped: the tiny
/// Inventory I/O window trips mid-mapping, the scan stops, and
/// the kept module carries the stop verdict.
#[test]
fn window_stopped_scan_marks_the_decode_stopped() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let window = InventoryWindowLimits::new(6144, 1 << 20, 64, 4096, 64).unwrap();
    let retained = InventoryRetainedLimits::new(8, 8, 8, 4, 4, 64 * 1024).unwrap();
    let limits = InventoryDiscoveryLimits::new(6144, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let outcome = fixture.run(&mut budget).unwrap();
    let stopped = budget.stopped_reason();
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
    assert_eq!(outcome.modules().len(), 1);
    assert!(stopped.is_some(), "the window trips the scan stop");
    assert!(
        outcome.modules()[0].tables_decode_stopped,
        "a stopped decode sets the backstop stop verdict"
    );
}

/// A completed-cursor replay carries the decode unstopped: the
/// re-emit proved its decode on an earlier pass, so the backstop
/// stop verdict stays clear on the replay.
#[test]
fn complete_cursor_replay_leaves_the_decode_unstopped() {
    let mut fixture = BracketFixture::new(8, false);
    let _mounts = pin_compact_mountinfo(&[&fixture.path]);
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (_, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let (_, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let (third, _) = armed_scan_pass(&mut fixture, limits, carried);
    let third = third.unwrap();
    assert!(
        third.modules()[0].tables_scan_finished,
        "the third pass replays the completed cursor"
    );
    assert!(
        !third.modules()[0].tables_decode_stopped,
        "the replay carries the unstopped verdict its completed decode proved"
    );
}

/// One provider with a single 12 MiB data mapping holding a table at
/// offset 0 and a rival table at 9 MiB, scanned under the production
/// 8 MiB per-object leg: pass one acquires the first 8 MiB only, so
/// the rival table waits for pass two's bounded continuation read.
struct BigMappingFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    view: ProcessView,
    maps: String,
    mem: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

struct BigMappingMemory {
    file: File,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl ScanMemory for BigMappingMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        self.log
            .borrow_mut()
            .push(format!("memory {offset:x} {}", bytes.len()));
        use std::os::unix::fs::FileExt as _;
        self.file.read_at(bytes, offset)
    }
}

impl ScanIo for BigMappingFixture {
    type Memory = BigMappingMemory;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        self.log.borrow_mut().push("maps".into());
        Ok(Box::new(std::io::Cursor::new(
            self.maps.as_bytes().to_vec(),
        )))
    }
    fn open_mem(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<BigMappingMemory> {
        Ok(BigMappingMemory {
            file: self.mem.try_clone()?,
            log: self.log.clone(),
        })
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

impl BigMappingFixture {
    const DATA_BASE: u64 = 0x100_0000;
    const DATA_LEN: u64 = 12 << 20;
    const RIVAL_AT: u64 = 9 << 20;
    const DEP_BASE: u64 = 0x9000;

    fn write_table(mem: &File, at: u64) {
        let mut table = vec![0u8; 69 * 8];
        table[..2].copy_from_slice(&[2, 40]);
        for slot in 0..68 {
            let pointer: u64 = match slot {
                0 => 0x1100,
                1 => 0,
                _ => Self::DEP_BASE + 0x100,
            };
            table[(slot + 1) * 8..(slot + 2) * 8].copy_from_slice(&pointer.to_le_bytes());
        }
        use std::os::unix::fs::FileExt as _;
        mem.write_all_at(&table, at).unwrap();
    }

    fn new_empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(72), std::process::id()).unwrap();
        let path = dir.path().join("big-provider.so");
        std::fs::write(&path, BracketFixture::minimal_provider_elf(8)).unwrap();
        let file = File::open(&path).unwrap();
        let key = crate::discovery::identity::retained_object_key(
            &view,
            &file,
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let identity = format!(
            "{:x}:{:x} {} {}",
            key.device.major,
            key.device.minor,
            key.inode,
            path.display()
        );
        let maps = format!(
            "1000-2000 r-xp 00000000 {identity}\n\
                 9000-a000 r-xp 00000000 08:01 999 /dependency.so\n\
                 {:x}-{:x} rw-p 00002000 {identity}\n",
            Self::DATA_BASE,
            Self::DATA_BASE + Self::DATA_LEN,
        );
        let mem = tempfile::tempfile().unwrap();
        mem.set_len(Self::DATA_BASE + Self::DATA_LEN).unwrap();
        Self {
            _dir: dir,
            path,
            view,
            maps,
            mem,
            log: Default::default(),
        }
    }

    fn new() -> Self {
        let fixture = Self::new_empty();
        Self::write_table(&fixture.mem, Self::DATA_BASE);
        Self::write_table(&fixture.mem, Self::DATA_BASE + Self::RIVAL_AT);
        fixture
    }

    fn run(&mut self, budget: &mut CaptureWorkBudget) -> Result<ScanOutcome, String> {
        let view = ProcessView::open(self.view.id(), self.view.pid()).unwrap();
        let hooks = HookRegistry::builtin();
        let hints = [self.path.clone()];
        scan_process_view_with_io(
            &ScanRequest {
                pid: view.pid(),
                hints: &hints,
                hooks: &hooks,
            },
            &view,
            budget,
            self,
        )
    }
}

/// A rival table 9 MiB into a 12 MiB mapping is never examined by an
/// 8 MiB per-object read, so pass one stays unfinished and grants no
/// finished-scan evidence; pass two continues from the byte frontier
/// and decodes both tables (a truncated snapshot cached as complete
/// would hide the rival and wrongly authorize sole-table semantics).
#[test]
fn rival_table_beyond_the_per_object_leg_is_found_on_the_next_pass() {
    let mut fixture = BigMappingFixture::new();
    let limits = ScanLimits {
        per_object_bytes: 8 << 20,
        total_bytes: u64::MAX,
    };
    let mut first =
        CaptureWorkBudget::new(limits).with_retained_file_facts(RetainedFileFacts::default());
    let outcome = fixture.run(&mut first).unwrap();
    let addresses: Vec<u64> = outcome.modules()[0]
        .tables
        .iter()
        .map(|table| table.address)
        .collect();
    assert_eq!(
        addresses,
        vec![BigMappingFixture::DATA_BASE],
        "pass one decodes only the table inside the first 8 MiB"
    );
    assert!(
        !outcome.modules()[0].tables_scan_finished,
        "the truncated 8 MiB prefix grants no finished-scan evidence"
    );
    let carried = first.take_retained_file_facts();
    assert_eq!(
        carried.cursor_counts(),
        CursorCounts {
            cursors: 1,
            unfinished: 1,
        },
        "the 4 MiB of unread bytes keep the object unfinished"
    );
    let mut second = CaptureWorkBudget::new(limits).with_retained_file_facts(carried);
    let outcome = fixture.run(&mut second).unwrap();
    let mut addresses: Vec<u64> = outcome.modules()[0]
        .tables
        .iter()
        .map(|table| table.address)
        .collect();
    addresses.sort_unstable();
    assert_eq!(
        addresses,
        vec![
            BigMappingFixture::DATA_BASE,
            BigMappingFixture::DATA_BASE + BigMappingFixture::RIVAL_AT
        ],
        "pass two continues from the byte frontier and decodes the rival table"
    );
    assert!(
        outcome.modules()[0].tables_scan_finished,
        "complete acquisition restores finished-scan evidence"
    );
    assert_eq!(
        second.take_retained_file_facts().cursor_counts().unfinished,
        0,
        "fully acquired passes converge"
    );
}

/// A large empty decode completes only with its absence row: 12 MiB
/// of zero bytes under production 8 MiB legs needs a re-prove pass
/// that itself stops on the leg, so completion lands on a later
/// pass that reads no fresh bytes. That pass must still file the
/// named absence row — a finished empty decode is never silent.
#[test]
fn large_empty_reproof_completion_files_its_row() {
    let mut fixture = BigMappingFixture::new_empty();
    let limits = ScanLimits {
        per_object_bytes: 8 << 20,
        total_bytes: u64::MAX,
    };
    let mut carried = RetainedFileFacts::default();
    let mut finished_passes = 0u32;
    for pass in 1..=6 {
        let mut budget = CaptureWorkBudget::new(limits).with_retained_file_facts(carried);
        let outcome = fixture.run(&mut budget).unwrap();
        carried = budget.take_retained_file_facts();
        assert_eq!(outcome.modules().len(), 1, "pass {pass} keeps its module");
        assert!(
            outcome.modules()[0].tables.is_empty(),
            "pass {pass}: zero bytes decode no tables"
        );
        if outcome.modules()[0].tables_scan_finished {
            finished_passes += 1;
            assert!(
                outcome
                    .skipped()
                    .iter()
                    .any(|skip| skip.reason.contains(NO_TABLE_FOUND_MARKER)),
                "pass {pass}: a finished empty decode files its absence row: {:?}",
                outcome.skipped()
            );
        }
        if carried.cursor_counts().unfinished == 0 {
            break;
        }
    }
    assert!(
        finished_passes > 0,
        "the large empty decode converges (non-vacuous)"
    );
}

/// One directly decodable legacy table (version 2.40, slot 0 in the
/// provider's own text, slot 1 NULL, the rest in /dependency.so),
/// mirroring `BracketFixture::populate_provider_memory` at any address.
fn write_legacy_table_at(mem: &File, at: u64) {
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
    mem.write_all_at(&table, at).unwrap();
}

/// One `CK_INTERFACE` triple (`name`, `function list`, `flags`).
fn write_interface_triple_at(mem: &File, at: u64, name: u64, table: u64, flags: u64) {
    use std::os::unix::fs::FileExt as _;
    for (slot, value) in [name, table, flags].into_iter().enumerate() {
        mem.write_all_at(&value.to_le_bytes(), at + (slot * 8) as u64)
            .unwrap();
    }
}

/// Drive one Inventory-policy scan pass with an armed budget: `limits`
/// plus the carried bundle, with the pass window and scan begun like
/// the collectors begin them. Returns the outcome and the bundle.
fn armed_inventory_scan_pass(
    fixture: &mut BracketFixture,
    limits: InventoryDiscoveryLimits,
    carried: RetainedFileFacts,
) -> (Result<ScanOutcome, String>, RetainedFileFacts) {
    let mut budget = CaptureWorkBudget::for_inventory(limits).with_retained_file_facts(carried);
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let outcome = fixture.run(&mut budget);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
    let carried = budget.take_retained_file_facts();
    (outcome, carried)
}

/// An interface refused by the retained-key ceiling is retried, not
/// lost: pass one admits the first triple and holds at the refused
/// second; pass two (fresh keys) admits it and converges with both
/// names. A sweep that finished past the refusal would replay the
/// first triple forever and never decode the second.
#[test]
fn refused_interface_is_retried_on_the_next_pass() {
    let mut fixture = BracketFixture::new(8, true);
    write_interface_triple_at(&fixture.mem, 0x5000, 0xb100, 0x4800, 0);
    write_interface_triple_at(&fixture.mem, 0x5100, 0xb200, 0x4800, 0);
    {
        use std::os::unix::fs::FileExt as _;
        fixture
            .mem
            .write_all_at(b"B-UNIQUE-NAME\0", 0xb200)
            .unwrap();
    }
    let limits = inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 1);
    let mut carried = RetainedFileFacts::default();
    let mut names = Vec::new();
    let mut finished = false;
    for _ in 0..3 {
        let (outcome, next) = armed_inventory_scan_pass(&mut fixture, limits, carried);
        carried = next;
        let outcome = outcome.unwrap();
        names = outcome.modules()[0]
            .interfaces
            .iter()
            .filter_map(|interface| interface.name_lossy.clone())
            .collect();
        names.sort();
        finished = outcome.modules()[0].tables_scan_finished;
        if carried.cursor_counts().unfinished == 0 {
            break;
        }
    }
    assert_eq!(
        names,
        vec!["B-UNIQUE-NAME".to_string(), "PKCS 11".to_string()],
        "the refused triple is retried with fresh keys, not dropped"
    );
    assert!(
        finished,
        "complete decoding restores finished-scan evidence"
    );
}

/// A table refused by the retained-key ceiling holds the table
/// frontier and converges across passes (three tables under a 1-key
/// ceiling need three passes). Guards the refusal-hold path while the
/// truncation and replay paths change around it.
#[test]
fn refused_table_holds_its_frontier_and_converges_across_passes() {
    let mut fixture = BracketFixture::new(8, true);
    write_legacy_table_at(&fixture.mem, 0x5800);
    write_legacy_table_at(&fixture.mem, 0x7500);
    let limits = inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 1);
    let mut carried = RetainedFileFacts::default();
    let mut addresses = Vec::new();
    let mut finished = false;
    for _ in 0..4 {
        let (outcome, next) = armed_inventory_scan_pass(&mut fixture, limits, carried);
        carried = next;
        let outcome = outcome.unwrap();
        addresses = outcome.modules()[0]
            .tables
            .iter()
            .map(|table| table.address)
            .collect();
        addresses.sort_unstable();
        finished = outcome.modules()[0].tables_scan_finished;
        if carried.cursor_counts().unfinished == 0 {
            break;
        }
    }
    assert_eq!(
        addresses,
        vec![0x4800, 0x5800, 0x7500],
        "each refused table is retried until all three decode"
    );
    assert!(
        finished,
        "complete decoding restores finished-scan evidence"
    );
}

/// A table the bracket refused for a changed external target must not
/// replay past that change: when the target change persists into pass
/// two, the cached decode misses its mapping dependencies and pass two
/// re-reads and re-decodes from the current mappings instead.
#[test]
fn changed_external_target_is_not_replayed_without_validation() {
    let mut fixture = BracketFixture::new(8, true);
    fixture.maps_b = fixture.maps_b.replace(
        "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    );
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let (first, carried) = armed_scan_pass(&mut fixture, limits, RetainedFileFacts::default());
    let first = first.unwrap();
    assert!(
        first
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "pass one refuses the table whose target moved: {:?}",
        first.modules()
    );
    // The target change persists: both of pass two's snapshots carry it.
    fixture.maps_a.clone_from(&fixture.maps_b);
    fixture.maps_reads = 0;
    fixture.log.borrow_mut().clear();
    let (second, _) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        log_reread_at_or_after(&fixture, 0x4000),
        "pass two must re-read the provider, not replay the refused decode: {:?}",
        fixture.log.borrow()
    );
    assert_eq!(
        second.modules()[0].tables.len(),
        1,
        "the re-decoded table validates against the current mappings"
    );
    assert!(
        second.modules()[0].tables_scan_finished,
        "a validated fresh decode restores finished-scan evidence"
    );
}

/// The replay path re-validates external targets every pass: a table
/// decoded and cached on pass one is refused again when its target
/// moves during pass two, exactly like a fresh decode. Replaying the
/// cached rows past the move would publish an unvalidated table with
/// finished-scan evidence.
#[test]
fn target_changed_during_the_replay_pass_refuses_the_table() {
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
    fixture.maps_b = fixture.maps_a.replace(
        "9000-a000 r-xp 00000000 08:01 999 /dependency.so",
        "9000-a000 r-xp 00000000 08:01 999 /replacement.so",
    );
    fixture.maps_reads = 0;
    let (second, carried) = armed_scan_pass(&mut fixture, limits, carried);
    let second = second.unwrap();
    assert!(
        second
            .modules()
            .iter()
            .all(|module| module.tables.is_empty()),
        "the replayed table is refused when its target moves: {:?}",
        second.modules()
    );
    assert!(
        second
            .skipped()
            .iter()
            .any(|skip| skip.reason.contains("mapping changed during acquisition")),
        "the refusal names the mapping change: {:?}",
        second.skipped()
    );
    assert!(
        carried.decode_cursors_for_test().is_empty(),
        "a proven mapping change discards the cached decode"
    );
}
