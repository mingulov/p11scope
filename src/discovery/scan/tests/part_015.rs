
/// Fix A: admission charges each unique table once. Byte-identical
/// repeats skip the candidate charge but still decode (per-view results
/// are never served from a cache); byte-different tables charge again.
#[test]
fn repeat_table_bytes_skip_the_candidate_charge_but_still_decode() {
    fn table_snapshot(version: u64, fields: usize) -> Vec<u8> {
        let mut snapshot = vec![0u8; 8 + fields * 8];
        snapshot[..8].copy_from_slice(&version.to_le_bytes());
        for slot in 0..fields {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        snapshot
    }

    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();

    let first_snapshot = table_snapshot(0x0203, 104);
    let first = decode_exact_table(
        &first_snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        None,
    )
    .expect("a valid table decodes")
    .expect("all slots walkable");
    assert_eq!(budget.table_candidates_count(), 1);

    let repeat = decode_exact_table(
        &first_snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        None,
    )
    .expect("a valid table decodes")
    .expect("the repeat decodes too, never from a cache");
    assert_eq!(repeat, first);
    assert_eq!(
        budget.table_candidates_count(),
        1,
        "byte-identical repeats must not burn another candidate"
    );

    let other_snapshot = table_snapshot(0x0003, 92);
    let other = decode_exact_table(
        &other_snapshot,
        0x7000,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        None,
    )
    .expect("a valid table decodes")
    .expect("different bytes decode");
    assert_ne!(other.version, first.version);
    assert_eq!(
        budget.table_candidates_count(),
        2,
        "byte-different tables burn again"
    );
}

// Two scans, one file: authored maps reference a real copied binary so the
// ELF-snapshot read has real bytes to charge. Executable mapping only: the
// group carries code (candidate_groups keeps it) but no readable data
// pages, so no target-memory reads pollute the per-scan I/O delta.
struct ElfExportFactsFixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    maps: String,
    mem: File,
    next_view: u32,
}

impl ScanIo for ElfExportFactsFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        _: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(
            self.maps.clone().into_bytes(),
        )))
    }
    fn open_mem(&mut self, _: &ProcessView, _: &mut CaptureWorkBudget) -> std::io::Result<File> {
        self.mem.try_clone()
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        _: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        view.run_while_same(|| ())
    }
}

impl ElfExportFactsFixture {
    fn new() -> Self {
        Self::new_in(tempfile::tempdir().unwrap())
    }

    fn new_in(dir: tempfile::TempDir) -> Self {
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        Self::wrap(dir, path)
    }

    /// A real hook-exporting provider, so sparse tests pin facts — not
    /// just the absence of facts — on files past the old whole-size gate.
    fn new_provider() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let c = dir.path().join("provider.c");
        let path = dir.path().join("provider.so");
        std::fs::write(
            &c,
            "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
                 unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n",
        )
        .unwrap();
        let ok = std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(&c)
            .status()
            .unwrap()
            .success();
        assert!(ok, "gcc failed for the provider fixture");
        Self::wrap(dir, path)
    }

    fn wrap(dir: tempfile::TempDir, path: PathBuf) -> Self {
        let view = ProcessView::open(ProcessViewId::for_test(71), std::process::id()).unwrap();
        let file = File::open(&path).unwrap();
        let key = crate::discovery::identity::retained_object_key(
            &view,
            &file,
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let maps = format!(
            "1000-2000 r-xp 00000000 {:x}:{:x} {} {}\n",
            key.device.major,
            key.device.minor,
            key.inode,
            path.display(),
        );
        let mem = tempfile::tempfile().unwrap();
        mem.set_len(0x2000).unwrap();
        Self {
            _dir: dir,
            path,
            maps,
            mem,
            next_view: 72,
        }
    }

    fn scan(&mut self, budget: &mut CaptureWorkBudget) -> ScanOutcome {
        let id = self.next_view;
        self.next_view += 1;
        let view = ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap();
        let hints = [self.path.clone()];
        let hooks = HookRegistry::builtin();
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
        .unwrap()
    }
}

#[test]
fn second_view_of_same_file_reads_no_elf_bytes() {
    let mut fixture = ElfExportFactsFixture::new();
    let file_len = std::fs::metadata(&fixture.path).unwrap().len();
    assert!(file_len > 0, "the fixture must have bytes worth caching");
    let mut budget = CaptureWorkBudget::default();

    // First scan reads the sparse ELF tables (plus maps and the mount table).
    let first = fixture.scan(&mut budget);
    let charged_first = budget.attempted_io_bytes();
    assert!(
        charged_first < file_len,
        "first scan charges sparse ELF tables, not the whole file: \
             {charged_first} < {file_len}"
    );
    assert_eq!(first.modules().len(), 1, "skipped: {:?}", first.skipped());

    // Second scan of the same file: maps/mountinfo bytes only, no ELF re-read.
    let second = fixture.scan(&mut budget);
    let charged_second = budget.attempted_io_bytes() - charged_first;
    assert_eq!(second.modules().len(), 1, "skipped: {:?}", second.skipped());
    assert_eq!(
        second.modules()[0].decoder_abi,
        first.modules()[0].decoder_abi,
        "both scans report the same ABI"
    );
    assert_eq!(
        second.modules()[0].exports,
        first.modules()[0].exports,
        "both scans report the same export names"
    );
    assert!(
        charged_second < file_len,
        "second scan must not re-read {file_len} ELF bytes (charged {charged_second})"
    );
    assert!(
        charged_second < charged_first,
        "the cache hit charges no ELF bytes: {charged_second} < {charged_first}"
    );
}

#[test]
fn changed_file_rereads_elf() {
    use std::io::Write as _;

    let mut fixture = ElfExportFactsFixture::new();
    let mut budget = CaptureWorkBudget::default();
    let first = fixture.scan(&mut budget);
    assert_eq!(first.modules().len(), 1, "skipped: {:?}", first.skipped());
    let charged_first = budget.attempted_io_bytes();

    // A size-changing rewrite between scans (same path and inode).
    let mut rewritten = std::fs::OpenOptions::new()
        .append(true)
        .open(&fixture.path)
        .unwrap();
    rewritten.write_all(&[0; 1024]).unwrap();
    drop(rewritten);
    let new_len = std::fs::metadata(&fixture.path).unwrap().len();

    // A changed file misses the cache: the ELF tables are read and charged again.
    let second = fixture.scan(&mut budget);
    let charged_second = budget.attempted_io_bytes() - charged_first;
    assert!(
        charged_second < new_len,
        "changed file is re-read sparsely: {charged_second} < {new_len}"
    );
    assert_eq!(second.modules().len(), 1, "skipped: {:?}", second.skipped());

    // A third scan hits the new pin: strictly fewer bytes than the re-read.
    let third = fixture.scan(&mut budget);
    let charged_third = budget.attempted_io_bytes() - charged_first - charged_second;
    assert_eq!(third.modules().len(), 1, "skipped: {:?}", third.skipped());
    assert!(
        charged_third < charged_second,
        "the re-read tables are cached again: {charged_third} < {charged_second}"
    );

    // The reported facts come from the new bytes, not the cached read.
    let file = File::open(&fixture.path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let hooks = HookRegistry::builtin();
    let wanted = hooks.names();
    let expected: Vec<String> = snapshot
        .exports_matching(&wanted)
        .unwrap()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(second.modules()[0].decoder_abi, Some(snapshot.abi()));
    assert_eq!(second.modules()[0].exports, expected);
}

#[test]
fn oversize_file_exports_are_checked_sparsely() {
    // A hook-exporting provider sparsely extended past the
    // per-operation allowance (the libxul shape): the export check
    // still reports facts, charging tables rather than the file.
    // Explicit small limits keep the fixture fast.
    let mut fixture = ElfExportFactsFixture::new_provider();
    let oversize = 2 * 1024 * 1024;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(oversize)
        .unwrap();
    let file_len = std::fs::metadata(&fixture.path).unwrap().len();
    let limits = ScanLimits {
        per_object_bytes: 1024 * 1024,
        total_bytes: u64::MAX,
    };
    assert!(file_len > limits.per_object_bytes);

    let mut budget = CaptureWorkBudget::new(limits);
    let outcome = fixture.scan(&mut budget);
    assert_eq!(
        outcome.modules().len(),
        1,
        "skipped: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.modules()[0].exports.is_empty(),
        "hook exports must be reported past the per-object cap"
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("too_large")),
        "no whole-size gate on the export check: {:?}",
        outcome.skipped()
    );
    assert!(
        budget.attempted_io_bytes() < file_len,
        "charged bytes must be tables, not the {file_len}-byte file: {}",
        budget.attempted_io_bytes()
    );
}

#[test]
fn sparse_read_charges_bounded_bytes() {
    // A 2 MiB provider: a whole-file read would charge megabytes, while
    // the export tables cost kilobytes.
    let mut fixture = ElfExportFactsFixture::new_provider();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(2 * 1024 * 1024)
        .unwrap();

    let mut budget = CaptureWorkBudget::default();
    let outcome = fixture.scan(&mut budget);
    assert_eq!(
        outcome.modules().len(),
        1,
        "skipped: {:?}",
        outcome.skipped()
    );
    assert!(
        !outcome.modules()[0].exports.is_empty(),
        "hook exports must be reported"
    );
    assert!(
        budget.attempted_io_bytes() < 1024 * 1024,
        "first scan must charge ELF tables, not the 2 MiB file: {}",
        budget.attempted_io_bytes()
    );
}

#[test]
fn retained_export_reads_preserve_getter_facts_and_refuse_exhausted_budgets() {
    let fixture = ElfExportFactsFixture::new_provider();
    let file = File::open(&fixture.path).unwrap();
    let size = file.metadata().unwrap().len();
    let wanted = ["C_GetFunctionList", "NSC_GetFunctionList", "not_exported"];
    let (facts, _) = ProofMeter::tallied(|m| read_export_facts(&file, &wanted, m));
    let (abi, exports, _) = facts.unwrap();
    assert_eq!(exports.len(), 2, "standard and vendor getter controls");

    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: size,
        total_bytes: size,
    });
    assert_eq!(
        read_retained_export_facts_budgeted(&file, &wanted, &mut budget).unwrap(),
        (abi, exports.clone())
    );
    assert_eq!(budget.attempted_io_bytes(), size);

    let mut bounded = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: size,
        total_bytes: size - 1,
    });
    let error = read_retained_export_facts_budgeted(&file, &wanted, &mut bounded).unwrap_err();
    assert!(error.contains(IO_CEILING_REASON), "{error}");
    assert_eq!(bounded.attempted_io_bytes(), size - 1);

    let mut expired = CaptureWorkBudget::default();
    expired.set_deadline(Some(0));
    let error = read_retained_export_facts_budgeted(&file, &wanted, &mut expired).unwrap_err();
    assert!(error.contains(SCAN_DEADLINE_REASON), "{error}");
    assert_eq!(expired.attempted_io_bytes(), 0);

    let mut inventory = CaptureWorkBudget::for_inventory(inventory_limits(size, 2, 1, 1, 1, 1));
    assert!(read_retained_export_facts_budgeted(&file, &wanted, &mut inventory).is_err());
    assert_eq!(inventory.attempted_io_bytes(), 0, "no active scan");
    let window = inventory.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = inventory.checkpoint(window.clone()).unwrap();
    assert_eq!(
        read_retained_export_facts_budgeted(&file, &wanted, &mut inventory).unwrap(),
        (abi, exports)
    );
    assert_eq!(inventory.attempted_io_bytes(), size);
    let error = read_retained_export_facts_budgeted(&file, &wanted, &mut inventory).unwrap_err();
    assert!(error.contains(IO_CEILING_REASON), "{error}");
    assert_eq!(inventory.attempted_io_bytes(), size);
    inventory.finish_scan(scan).unwrap();
    inventory.finish_window(window).unwrap();
}

#[test]
fn sparse_export_charge_applies_capture_ceiling_post_hoc() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let file = File::open(&path).unwrap();
    let hooks = HookRegistry::builtin();
    let wanted = hooks.names();

    // No room for even the ELF header: the identical ceiling skip today's
    // mid-read abort produces, with the budget saturated as today.
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 10,
    });
    let error = read_export_facts_budgeted(&file, &wanted, &mut budget).unwrap_err();
    assert_eq!(error, format!("read failed: {IO_CEILING_REASON}"));
    assert_eq!(budget.attempted_io_bytes(), 10);

    // Room for the tables: bounded bytes charged, facts equal the oracle.
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (abi, exports) = read_export_facts_budgeted(&file, &wanted, &mut budget).unwrap();
    let charged = budget.attempted_io_bytes();
    assert!(
        charged > 0 && charged < 1024 * 1024,
        "the tables must cost bounded bytes: {charged}"
    );
    let snapshot = ElfSnapshot::read(&file).unwrap();
    assert_eq!(abi, snapshot.abi());
    assert_eq!(exports, snapshot.exports_matching(&wanted).unwrap());
}

/// A3-M1 hardening: a failed post-read re-pin refuses with the pin's own
/// I/O message — never folded into the changed-file retry. `before` and
/// the mismatching pin are real `pin_of` values from two files (distinct
/// inodes, so deterministically unequal); the I/O error carries `pin_of`'s
/// verbatim `fstat failed` shape. (An end-to-end injection would need an
/// fd-closing hook — racy under parallel tests — or a `pin_of` seam, so
/// the decision itself is pinned here; the call-site wiring is enforced
/// by the dead-code lint denying an uncalled helper.)
#[test]
fn post_read_pin_io_error_reports_its_own_message() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.so");
    let second = dir.path().join("second.so");
    std::fs::copy("/bin/sh", &first).unwrap();
    std::fs::copy("/bin/sh", &second).unwrap();
    let before = pin_of(&File::open(&first).unwrap()).unwrap();
    let other = pin_of(&File::open(&second).unwrap()).unwrap();
    assert_ne!(other, before, "distinct files pin distinctly");

    // The I/O arm: a failed re-pin reports its own message, still refused.
    let io = "fstat failed: simulated I/O failure".to_string();
    assert_eq!(
        check_pin_after_read(Err(io.clone()), &before),
        Err(io),
        "a pin I/O error must not be misdescribed as a change"
    );
    // The refusal arm: a changed file keeps the retry message.
    assert_eq!(
        check_pin_after_read(Ok(other), &before),
        Err("file changed while it was being scanned - retry".to_string())
    );
    // The stable arm: an unchanged file passes with no refusal.
    assert_eq!(check_pin_after_read(Ok(before), &before), Ok(()));
}

/// SYSPLAN E07: a saturated table budget must still recognize unchanged
/// repeats. 512 distinct candidate tables sharing one endpoint set fill
/// the ceiling; an unchanged rescan of two of them must decode both with
/// no new charges and no exhaustion evidence — budget-limited absence
/// must never look like the tables disappeared.
#[test]
fn e07_saturated_table_budget_still_recognizes_unchanged_repeats() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-80000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table_len = 8 + 104 * 8;
    let mut snapshot = vec![0u8; 512 * table_len];
    for table in 0..512 {
        let base = table * table_len;
        snapshot[base..base + 8].copy_from_slice(&0x0203u64.to_ne_bytes());
        for slot in 0..104 {
            let at = base + 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_ne_bytes());
        }
    }
    let mut budget = CaptureWorkBudget::default();
    let (tables, skipped) = detect_tables(&snapshot, 0x7000, &map_index, &mut budget);
    assert_eq!(tables.len(), 512, "all distinct candidates decode");
    assert!(
        skipped.is_empty(),
        "exactly filling the ceiling refuses nothing: {skipped:?}"
    );
    assert_eq!(budget.table_candidates_count(), 512);
    assert!(
        tables
            .windows(2)
            .all(|pair| pair[0].entries == pair[1].entries),
        "512 candidate tables share few endpoints"
    );

    // An unchanged rescan of two of the same tables at their own
    // addresses: repeats, recognized under the saturated cap.
    let rescan = snapshot[..2 * table_len].to_vec();
    let (repeated, rescan_skipped) = detect_tables(&rescan, 0x7000, &map_index, &mut budget);
    assert_eq!(
        repeated.len(),
        2,
        "an unchanged rescan under a saturated cap still decodes its repeats"
    );
    assert_eq!(repeated[0], tables[0]);
    assert_eq!(repeated[1], tables[1]);
    assert_eq!(
        budget.table_candidates_count(),
        512,
        "repeats must not burn new candidates"
    );
    assert!(
        rescan_skipped.is_empty(),
        "nothing new was refused, so no exhaustion evidence is owed: {rescan_skipped:?}"
    );
}

/// SYSPLAN E09: one unchanged interface rescanned 513 times charges the
/// 512-record lifetime allowance once. Attempted I/O and work accrue on
/// every rescan — uniqueness deduplicates cardinality, never work.
#[test]
fn e09_repeated_interface_rescans_charge_once_but_work_every_time() {
    let maps = parse_maps(
        b"0-1000 r--p 00000000 08:01 7 /lib/provider.so\n\
              1000-3000 r-xp 00001000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let name_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(name_file.path(), b"_PKCS 11\0").unwrap();
    let mem = File::open(name_file.path()).unwrap();
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0x2000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[..WORD].copy_from_slice(&1u64.to_ne_bytes());
    snapshot[WORD..2 * WORD].copy_from_slice(&table.address.to_ne_bytes());
    let key = ObjectKey::of(&maps[0]);
    let mut budget = CaptureWorkBudget::default();

    let mut first_io = 0;
    for scan in 0..513 {
        let mut operation_bytes = 0;
        let (interfaces, skipped) = scan_interfaces(
            &snapshot,
            &mem,
            std::slice::from_ref(&table),
            &map_index,
            key,
            &mut budget,
            &mut operation_bytes,
        );
        assert_eq!(
            interfaces.len(),
            1,
            "rescan {scan}: the unchanged interface still decodes"
        );
        assert_eq!(interfaces[0].name_class, "exact_standard");
        assert!(
            skipped.is_empty(),
            "rescan {scan}: a repeat refuses nothing: {skipped:?}"
        );
        if scan == 0 {
            first_io = budget.attempted_io_bytes();
            assert!(first_io > 0, "the name read charges attempted I/O");
        }
    }
    assert_eq!(
        budget.interface_records_count(),
        1,
        "513 rescans of one interface consume one lifetime record"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        513 * first_io,
        "attempted I/O accrues per rescan, independent of uniqueness"
    );
    assert_eq!(
        budget.work_units_count(),
        513,
        "work accrues per rescan, independent of uniqueness"
    );
}

/// SYSPLAN E09 countercontrol: a changed table at a reused address is a
/// new interface, not a repeat — while a genuine repeat across processes
/// sharing one provider inode stays free.
#[test]
fn e09_changed_table_at_a_reused_address_charges_again() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00001000 08:01 7 /lib/provider.so\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let table_v2 = ScannedTable {
        version: (2, 3),
        walk: "full",
        entries: Vec::new(),
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut table_v3 = table_v2.clone();
    table_v3.version = (3, 2);
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[WORD..2 * WORD].copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let key = ObjectKey::of(&maps[0]);
    let mut budget = CaptureWorkBudget::default();
    let mut operation_bytes = 0;

    let (first, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table_v2),
        &map_index,
        key,
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(first.len(), 1);
    assert!(skipped.is_empty());
    assert_eq!(budget.interface_records_count(), 1);

    // Same address, changed table: a new interface, charged again.
    let (changed, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table_v3),
        &map_index,
        key,
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(changed.len(), 1, "the changed table still decodes");
    assert!(skipped.is_empty());
    assert_eq!(
        budget.interface_records_count(),
        2,
        "a changed table at a reused address is not a false repeat"
    );

    // The original table again: a genuine repeat, free.
    let (repeat, skipped) = scan_interfaces(
        &snapshot,
        &mem,
        std::slice::from_ref(&table_v2),
        &map_index,
        key,
        &mut budget,
        &mut operation_bytes,
    );
    assert_eq!(repeat.len(), 1);
    assert!(skipped.is_empty());
    assert_eq!(
        budget.interface_records_count(),
        2,
        "a genuine repeat must not burn another record"
    );
}

/// SYSPLAN E09 runtime countercontrol: anonymous tables have no stable
/// file owner, so their interfaces are scoped to one process generation
/// and sensitive to content — a freed slot reallocated with different
/// entries at a reused address charges again.
#[test]
fn e09_runtime_interface_repeats_are_view_scoped_and_content_sensitive() {
    let maps = parse_maps(
        b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              7000-9000 rw-p 00000000 00:00 0\n",
    )
    .unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let entry = |file_offset: u64| ScannedEntry {
        name: function_name(0).unwrap(),
        object: ObjectKey::of(&maps[0]),
        object_path: "/lib/provider.so".to_string(),
        file_offset,
    };
    let table = ScannedTable {
        version: (2, 3),
        walk: "full",
        entries: vec![entry(0x100)],
        null_entries: vec![function_name(1).unwrap()],
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: None,
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut changed = table.clone();
    changed.entries = vec![entry(0x200)];
    let mut snapshot = vec![0u8; INTERFACE_BYTES];
    snapshot[WORD..2 * WORD].copy_from_slice(&0x7000u64.to_ne_bytes());
    let mem = tempfile::tempfile().unwrap();
    let key = ObjectKey::of(&maps[0]);
    let mut budget = CaptureWorkBudget::default();
    let mut operation_bytes = 0;
    let scan = |budget: &mut CaptureWorkBudget,
                operation_bytes: &mut u64,
                tables: &[ScannedTable],
                view: ProcessViewId|
     -> usize {
        let (interfaces, skipped) = scan_interfaces_for_layout(
            LinuxLayout::Lp64,
            &snapshot,
            0,
            &mem,
            tables,
            &map_index,
            key,
            budget,
            operation_bytes,
            Some(view),
        );
        assert_eq!(interfaces.len(), 1, "every scan still decodes");
        assert!(skipped.is_empty(), "{skipped:?}");
        budget.interface_records_count()
    };

    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            std::slice::from_ref(&table),
            ProcessViewId::for_test(0)
        ),
        1
    );
    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            std::slice::from_ref(&table),
            ProcessViewId::for_test(0)
        ),
        1,
        "an unchanged repeat in the same generation is free"
    );
    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            std::slice::from_ref(&table),
            ProcessViewId::for_test(1)
        ),
        2,
        "a new process generation is not a repeat"
    );
    assert_eq!(
        scan(
            &mut budget,
            &mut operation_bytes,
            &[changed],
            ProcessViewId::for_test(1)
        ),
        3,
        "changed entries at a reused address charge again"
    );
}

/// The scan-to-live-candidate boundary: only verified absence is benign.
/// Every bounded/incomplete outcome — ceilings, stops, refusals, partial
/// reads — truncates, and unknown future reasons fail closed.
#[test]
fn no_table_skip_reason_ends_with_the_discover_action() {
    assert_eq!(
        no_table_found_reason("/usr/lib64/pkcs11/libsofthsm2.so", false),
        "no function table was found in its file-backed data; a table built at run time in \
             .bss or on the heap is outside the memory scan's reach; to observe it, run \
             p11scope-discover --module /usr/lib64/pkcs11/libsofthsm2.so -o <manifest.json> and \
             pass --manifest <manifest.json>"
    );
    let hinted = no_table_found_reason("/opt/p11.so", true);
    assert!(
        hinted.starts_with("matched a --module hint; "),
        "{hinted:?} must keep the hint prefix"
    );
    assert!(
        hinted.ends_with(
            "; to observe it, run p11scope-discover --module /opt/p11.so -o <manifest.json> \
                 and pass --manifest <manifest.json>"
        ),
        "{hinted:?} must end with the action naming its own path"
    );
    assert!(!hinted.contains('\n'), "{hinted:?} must stay one line");
}

#[test]
fn no_table_found_reason_quotes_paths_needing_shell_quoting() {
    let spaced = no_table_found_reason("/opt/my providers/p11.so", false);
    assert!(
        spaced.ends_with(
            "; to observe it, run p11scope-discover --module '/opt/my providers/p11.so' -o \
                 <manifest.json> and pass --manifest <manifest.json>"
        ),
        "{spaced:?} must quote a path with spaces"
    );
    assert!(!spaced.contains('\n'), "{spaced:?} must stay one line");
    let quoted = no_table_found_reason("/opt/p11's;rm/x.so", false);
    assert!(
        quoted.contains("--module '/opt/p11'\\''s;rm/x.so' -o"),
        "{quoted:?} must escape the quote and stay one shell word"
    );
}
