
/// Healthy twin: the same file inspected twice reuses its cached
/// inspection and export facts (the cache still serves the common case).
#[test]
fn same_file_inspection_is_reused_from_cache() {
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    let key = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
        stamp: scopekit_identity::Stamp::joined(file.metadata().unwrap().dev(), pin_of(&file).unwrap(), None),
    };
    let facts = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    assert!(budget.note_inspected_file(key, inspected.clone()));
    assert!(budget.note_elf_export_facts(key, facts.clone()));
    assert_eq!(budget.inspected_file(&key), Some(inspected));
    assert_eq!(budget.elf_export_facts_for(&key), Some(facts));

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_cache_byte_limit_accepts_exact_size_and_refuses_one_over() {
    let file = File::open("/bin/sh").unwrap();
    let key = InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode: 7,
        stamp: scopekit_identity::Stamp::joined(file.metadata().unwrap().dev(), pin_of(&file).unwrap(), None),
    };
    let exact = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    let exact_bytes = export_cache_bytes(&key, &exact);
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 1, 1, 1, exact_bytes).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(
        InventoryDiscoveryLimits::new(1024, window, retained).unwrap(),
    );
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    assert!(budget.note_elf_export_facts(key, exact.clone()));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);
    let one_over = elf_export_facts(exact.abi, vec![("C_GetFunctionList_".into(), 7)]);
    assert_eq!(export_cache_bytes(&key, &one_over), exact_bytes + 1);
    assert!(!budget.note_elf_export_facts(key, one_over));
    assert_eq!(budget.elf_export_facts_for(&key), Some(exact));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

/// The loader-facts wrapper keeps its own entry allowance: a full
/// export map refuses further exports but never loader retention, and
/// the loader map refuses its own second entry past the same limit
/// value. Bytes share the one ceiling; a sealed budget refuses.
#[test]
fn inventory_loader_cache_bounds_are_separate_and_exact() {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let fd_dev = file.metadata().unwrap().dev();
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(2, 1, 1, 1, 1, u64::MAX).unwrap();
    let limits = InventoryDiscoveryLimits::new(1024, window, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    let export_key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        stamp: scopekit_identity::Stamp::joined(fd_dev, pin, None),
    };
    let exports = elf_export_facts(ElfAbi::Lp64, vec![("C_GetFunctionList".into(), 7)]);
    assert!(budget.note_elf_export_facts(export_key(1), exports.clone()));
    assert!(!budget.note_elf_export_facts(export_key(2), exports));

    let loader_key = |device| scopekit_identity::Stamp::joined(device, pin, None);
    let loader_facts = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    // The export map is full, but the loader map counts separately.
    assert!(budget.note_loader_elf_facts(loader_key(1), loader_facts.clone()));
    assert_eq!(
        budget.loader_elf_facts_for(&loader_key(1)),
        Some(loader_facts.clone())
    );
    // The loader map's own allowance is the same limit value: one more
    // entry refuses.
    assert!(!budget.note_loader_elf_facts(loader_key(2), loader_facts.clone()));

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();

    // Sealed on a fresh budget: the loader map is empty, so only the
    // no-active-scan gate can refuse (on the budget above, entry
    // fullness would refuse for the wrong reason).
    let mut sealed = CaptureWorkBudget::for_inventory(limits);
    let token = sealed.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = sealed.checkpoint(token.clone()).unwrap();
    sealed.finish_scan(scan).unwrap();
    assert!(!sealed.note_loader_elf_facts(loader_key(3), loader_facts));
    sealed.finish_window(token).unwrap();
}

/// The loader-facts byte gate is exact: a value sized exactly to the
/// shared ceiling retains, and one byte over refuses with the old value
/// intact.
#[test]
fn inventory_loader_cache_byte_limit_accepts_exact_size_and_refuses_one_over() {
    let pin = pin_of(&File::open("/bin/sh").unwrap()).unwrap();
    let key = scopekit_identity::Stamp::joined(9, pin, None);
    let exact = LoaderElfFacts {
        abi: ElfAbi::Lp64,
        hook: Ok(None),
        state_address: Ok(None),
    };
    let exact_bytes = loader_cache_bytes(&key, &exact);
    let window = InventoryWindowLimits::new(1024, 32, 4, 512, 4).unwrap();
    let retained = InventoryRetainedLimits::new(1, 1, 1, 1, 1, exact_bytes).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(
        InventoryDiscoveryLimits::new(1024, window, retained).unwrap(),
    );
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();

    assert!(budget.note_loader_elf_facts(key, exact.clone()));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);
    let one_over = LoaderElfFacts {
        abi: exact.abi,
        hook: Err("e".into()),
        state_address: Ok(None),
    };
    assert_eq!(loader_cache_bytes(&key, &one_over), exact_bytes + 1);
    assert!(!budget.note_loader_elf_facts(key, one_over));
    assert_eq!(budget.loader_elf_facts_for(&key), Some(exact));
    assert_eq!(budget.retained_counts().bytes, exact_bytes);

    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_adaptive_windows_respect_policy_maxima_and_operation_continuations() {
    let maximum = InventoryWindowLimits::new(8, 8, 2, 136, 2).unwrap();
    let retained = InventoryRetainedLimits::new(4, 4, 4, 1, 1, 4096).unwrap();
    let limits = InventoryDiscoveryLimits::new(4, maximum, retained).unwrap();
    let mut budget = CaptureWorkBudget::for_inventory(limits);
    let oversized = InventoryWindowLimits::new(8, 9, 2, 136, 2).unwrap();
    assert!(
        budget
            .begin_window_with_limits(WindowId::new(1), oversized, 100)
            .is_err()
    );

    let small = InventoryWindowLimits::new(4, 2, 1, 68, 1).unwrap();
    let first = budget
        .begin_window_with_limits(WindowId::new(1), small, 100)
        .unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    assert_eq!(budget.allowed_io(3, 8), 1);
    budget.record_io(1);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(first).unwrap();

    let second = budget
        .begin_window_with_limits(WindowId::new(2), small, 200)
        .unwrap();
    let scan = budget.checkpoint(second.clone()).unwrap();
    assert_eq!(
        budget.allowed_io(4, 1),
        0,
        "renewal does not reset a continued operation's size guard"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(second).unwrap();

    let third = budget
        .begin_window_with_limits(WindowId::new(3), small, 300)
        .unwrap();
    let scan = budget.checkpoint(third.clone()).unwrap();
    assert!(budget.admit_decoded_table(68));
    assert!(!budget.admit_decoded_table(1));
    budget.finish_scan(scan).unwrap();
    budget.finish_window(third).unwrap();

    let fourth = budget
        .begin_window_with_limits(WindowId::new(4), small, 400)
        .unwrap();
    let scan = budget.checkpoint(fourth.clone()).unwrap();
    assert!(budget.admit_decoded_interface());
    assert!(!budget.admit_decoded_interface());
    budget.finish_scan(scan).unwrap();
    budget.finish_window(fourth).unwrap();
}

#[test]
fn inventory_reader_exhausts_window_a_and_progresses_in_b_with_sticky_totals() {
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(4, 32, 2, 136, 2, 4));
    let first = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(first.clone()).unwrap();
    let mut first_reader = std::io::Cursor::new(b"17 1\n".as_slice());
    assert_eq!(
        read_mountinfo_with(&mut first_reader, &mut budget, 8, |_| None).unwrap_err().to_string(),
        IO_CEILING_REASON
    );
    assert_eq!(budget.attempted_io_bytes(), 4);
    budget.finish_scan(scan).unwrap();
    let receipt = budget.finish_window(first).unwrap();
    assert_eq!(receipt.io_bytes(), 4);
    assert_eq!(receipt.stop_reason(), Some(IO_CEILING_REASON));

    let second = budget.begin_window(WindowId::new(2), u64::MAX).unwrap();
    let scan = budget.checkpoint(second.clone()).unwrap();
    let mut second_reader = std::io::Cursor::new(b"a\n".as_slice());
    assert_eq!(
        read_mountinfo_with(&mut second_reader, &mut budget, 8, |_| None).unwrap(),
        "a\n"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        6,
        "lifetime I/O stays cumulative"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(second).unwrap();
    assert_eq!(
        budget.window_exhaustions(),
        1,
        "the prior loss stays sticky"
    );
}

#[test]
fn inventory_export_preflight_refuses_before_excess_io() {
    let file = File::open("/bin/sh").unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(16, 32, 2, 136, 2, 4));
    let token = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(token.clone()).unwrap();
    let error = read_export_facts_budgeted(&file, &hooks.names(), &mut budget).unwrap_err();
    assert_eq!(error, format!("read failed: {IO_CEILING_REASON}"));
    assert_eq!(
        budget.attempted_io_bytes(),
        16,
        "the refused window drains its remainder, spending nothing beyond it"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(token).unwrap();
}

#[test]
fn inventory_export_refuses_without_owned_live_work() {
    // v0.8.0: the structural post-read debit replaced the reservation.
    // A window without a scan refuses before parsing (nothing spent);
    // a past deadline or an exhausted work allowance refuses after the
    // parse with its named stop (the structural debit is not refunded).
    let file = File::open("/bin/sh").unwrap();
    let size = file.metadata().unwrap().len();
    let wanted: [&str; 0] = [];

    let mut no_scan = CaptureWorkBudget::for_inventory(inventory_limits(size, 2, 1, 1, 1, 1));
    let window = no_scan.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &wanted, &mut no_scan).unwrap_err();
    assert_eq!(
        error,
        "read failed: inventory discovery requires an active scan"
    );
    assert_eq!(no_scan.attempted_io_bytes(), 0);
    no_scan.finish_window(window).unwrap();

    let mut expired = CaptureWorkBudget::for_inventory(inventory_limits(size, 1 << 20, 1, 1, 1, 1));
    let window = expired.begin_window(WindowId::new(1), 0).unwrap();
    let scan = expired.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &wanted, &mut expired).unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert!(
        expired.attempted_io_bytes() > 0,
        "the structural debit is not refunded by the deadline"
    );
    assert_eq!(expired.stopped_reason(), Some(SCAN_DEADLINE_REASON));
    expired.finish_scan(scan).unwrap();
    expired.finish_window(window).unwrap();

    let mut stopped = CaptureWorkBudget::for_inventory(inventory_limits(size, 1, 1, 1, 1, 1));
    let window = stopped.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = stopped.checkpoint(window.clone()).unwrap();
    assert!(stopped.charge(1));
    assert!(!stopped.charge(1));
    let error = read_raw_scan_facts_budgeted(&file, &wanted, &mut stopped).unwrap_err();
    assert_eq!(error, WORK_CEILING_REASON);
    assert!(
        stopped.attempted_io_bytes() > 0,
        "the structural debit is not refunded by the stop"
    );
    assert_eq!(stopped.stopped_reason(), Some(WORK_CEILING_REASON));
    stopped.finish_scan(scan).unwrap();
    stopped.finish_window(window).unwrap();
}

/// v0.8.0: the inventory full-length reservation is retired. A
/// sparse provider past the old 512 MiB object cap is examined
/// under a window far smaller than the file, charging its tables
/// rather than its length.
#[test]
fn inventory_export_check_charges_tables_not_file_length() {
    let fixture = ElfExportFactsFixture::new_provider();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap()
        .set_len(600 * 1024 * 1024)
        .unwrap();
    let file_len = std::fs::metadata(&fixture.path).unwrap().len();
    let wanted = ["C_GetFunctionList", "NSC_GetFunctionList", "not_exported"];
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let file = File::open(&fixture.path).unwrap();
    let facts = read_raw_scan_facts_budgeted(&file, &wanted, &mut budget).unwrap();
    assert_eq!(facts.exports.len(), 2, "standard and vendor hooks");
    let charged = budget.attempted_io_bytes();
    assert!(
        charged > 0 && charged < file_len,
        "structural charge {charged} must sit between 0 and the {file_len}-byte file"
    );
    assert!(
        charged < 1024 * 1024,
        "tables of a small provider cost kilobytes, not {charged} bytes"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// v0.8.0: a failed export parse charges nothing beyond its probe,
/// and a starved window or a past deadline keeps its named gap —
/// never a size refusal. The C1 gate refuses malformed images before
/// any parse, charging only the 64-byte header probe it read.
#[test]
fn inventory_export_check_keeps_ceiling_and_deadline_gaps() {
    let malformed = tempfile::tempfile().unwrap();
    malformed.set_len(4096).unwrap();
    let mut failed = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = failed.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = failed.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&malformed, &[], &mut failed).unwrap_err();
    assert!(
        error.contains("not parseable") || error.contains("not an ELF"),
        "a malformed image refuses by parse, got {error:?}"
    );
    assert_eq!(
        failed.attempted_io_bytes(),
        64,
        "a gate refusal debits only its header probe, nothing post-read"
    );
    failed.finish_scan(scan).unwrap();
    failed.finish_window(window).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let mut starved =
        CaptureWorkBudget::for_inventory(inventory_limits(1, 1 << 20, 4096, 32768, 4096, 512));
    let window = starved.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = starved.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &[], &mut starved).unwrap_err();
    assert_eq!(error, format!("read failed: {IO_CEILING_REASON}"));
    starved.finish_scan(scan).unwrap();
    starved.finish_window(window).unwrap();

    let file = File::open("/bin/sh").unwrap();
    let mut expired = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = expired.begin_window(WindowId::new(1), 1).unwrap();
    let scan = expired.checkpoint(window.clone()).unwrap();
    let error = read_raw_scan_facts_budgeted(&file, &[], &mut expired).unwrap_err();
    assert_eq!(error, SCAN_DEADLINE_REASON);
    assert!(
        expired.attempted_io_bytes() > 0,
        "the structural debit is not refunded by the deadline"
    );
    expired.finish_scan(scan).unwrap();
    expired.finish_window(window).unwrap();
}

/// Synthetic ELF64 with `phnum` zero program headers: PT_NULL, so
/// the legacy parser accepts any count and only the table gate
/// refuses the over-cap file.
fn write_many_phdr_elf(path: &Path, phnum: u16) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&phnum.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(64 + phnum as usize * 56, 0);
    std::fs::write(path, bytes).unwrap();
}

/// Tiny Mach-O 64 header (64 bytes): the gate refuses on the magic
/// alone, so no load commands are needed for the caching twin.
fn write_tiny_macho(path: &Path) {
    let mut bytes = [0u8; 64];
    bytes[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
    bytes[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

/// Tiny big-endian ELF64 header (64 bytes): the gate refuses on the
/// data encoding alone.
fn write_tiny_bigendian_elf(path: &Path) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 2;
    header[6] = 1;
    std::fs::write(path, header).unwrap();
}

/// Sparse ELF32 with a 2 GiB `.dynsym` (120-byte section table,
/// 4 KiB on disk): section 1 is DYNSYM (`sh_size` 2 GiB at offset
/// 4096, linked to section 2), section 2 is a 16-byte dynstr
/// doubling as the section-name table. 32-bit because 2 GiB is a
/// multiple of the 16-byte `Elf32_Sym` but not of the 24-byte
/// `Elf64_Sym`. Without the C2 gate the walk iterates 134M zero
/// symbols and charges 2 GiB after the walk, draining the pass
/// window.
fn write_sparse_huge_dynsym_elf(path: &Path) {
    const DYNSYM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const DYNSYM_OFF: u64 = 4096;
    let mut header = [0u8; 52];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 1;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&3u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[28..32].copy_from_slice(&0u32.to_le_bytes());
    header[32..36].copy_from_slice(&52u32.to_le_bytes());
    header[40..42].copy_from_slice(&52u16.to_le_bytes());
    header[42..44].copy_from_slice(&32u16.to_le_bytes());
    header[46..48].copy_from_slice(&40u16.to_le_bytes());
    header[48..50].copy_from_slice(&3u16.to_le_bytes());
    header[50..52].copy_from_slice(&2u16.to_le_bytes());
    let mut shdr1 = [0u8; 40];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..12].copy_from_slice(&2u32.to_le_bytes());
    shdr1[16..20].copy_from_slice(&(DYNSYM_OFF as u32).to_le_bytes());
    shdr1[20..24].copy_from_slice(&(DYNSYM_BYTES as u32).to_le_bytes());
    shdr1[24..28].copy_from_slice(&2u32.to_le_bytes());
    shdr1[32..36].copy_from_slice(&4u32.to_le_bytes());
    shdr1[36..40].copy_from_slice(&16u32.to_le_bytes());
    let mut shdr2 = [0u8; 40];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..12].copy_from_slice(&2u32.to_le_bytes());
    shdr2[16..20].copy_from_slice(&172u32.to_le_bytes());
    shdr2[20..24].copy_from_slice(&16u32.to_le_bytes());
    shdr2[32..36].copy_from_slice(&1u32.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 40]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&[0u8; 16]).unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(DYNSYM_OFF + DYNSYM_BYTES).unwrap();
}

fn object_key_of(file: &File) -> ObjectKey {
    use std::os::unix::fs::MetadataExt as _;
    let meta = file.metadata().unwrap();
    ObjectKey {
        device: Device {
            major: u64::from(libc::major(meta.dev())),
            minor: u64::from(libc::minor(meta.dev())),
        },
        inode: meta.ino(),
    }
}

/// Table bytes the gate pre-charges for one file: the ELF header
/// plus both header tables, from the file's own header words.
fn header_table_bytes(file: &File) -> u64 {
    use std::os::unix::fs::FileExt as _;
    let mut header = [0u8; 64];
    file.read_at(&mut header, 0).unwrap();
    let phnum = u16::from_le_bytes(header[56..58].try_into().unwrap()) as u64;
    let phentsize = u16::from_le_bytes(header[54..56].try_into().unwrap()) as u64;
    let shnum = u16::from_le_bytes(header[60..62].try_into().unwrap()) as u64;
    let shentsize = u16::from_le_bytes(header[58..60].try_into().unwrap()) as u64;
    64 + phnum * phentsize + shnum * shentsize
}

/// B1: a program-header table over 64 KiB refuses with its named
/// gap before any parse, charging only the header probe it read.
#[test]
fn inventory_table_gate_refuses_huge_tables_without_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("many-phdr.so");
    write_many_phdr_elf(&path, 2048);
    let file = File::open(&path).unwrap();
    let key = object_key_of(&file);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let error = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
    assert_eq!(
        error,
        "ELF program-header table is 114688 bytes; limit is 65536"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        64,
        "the refusal charges its 64-byte header probe only"
    );
    assert_eq!(budget.work_units_count(), 0);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// B1/C2: table work spends against the window before the parse:
/// a work allowance smaller than the table entries refuses with the
/// work ceiling owing only the pre-charged tables and dynamic spans,
/// never the full structural charge (only the section-name remainder
/// rides post-parse).
#[test]
fn inventory_table_precharge_spends_work_before_parsing() {
    let fixture = ElfExportFactsFixture::new_provider();
    let file = File::open(&fixture.path).unwrap();
    let key = object_key_of(&file);
    let (gated, _) = scopekit_elf::read_table_bounds(&file);
    let tables = gated.expect("the fixture parses").table_bytes();
    let mut budget =
        CaptureWorkBudget::for_inventory(inventory_limits(8 << 20, 1, 4096, 32768, 4096, 512));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let error = provider_facts_for(&file, key, &["C_GetFunctionList"], &mut budget).unwrap_err();
    assert_eq!(error, WORK_CEILING_REASON);
    assert_eq!(
        budget.attempted_io_bytes(),
        tables,
        "the work refusal owes the pre-charged tables only"
    );
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
    let mut whole = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = whole.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = whole.checkpoint(window.clone()).unwrap();
    provider_facts_for(&file, key, &["C_GetFunctionList"], &mut whole).unwrap();
    assert!(
        whole.attempted_io_bytes() > tables,
        "structural {} must exceed tables {tables}",
        whole.attempted_io_bytes()
    );
    whole.finish_scan(scan).unwrap();
    whole.finish_window(window).unwrap();
}

/// B1: the table refusal caches per file identity: the repeat
/// names the same gap owing nothing more — no re-read, no
/// re-spend.
#[test]
fn inventory_table_refusal_is_cached_per_file_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("many-phdr.so");
    write_many_phdr_elf(&path, 2048);
    let file = File::open(&path).unwrap();
    assert!(
        crate::discovery::identity::stat_names_the_bytes(&file),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let key = object_key_of(&file);
    let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
        8 << 20,
        1 << 20,
        4096,
        32768,
        4096,
        512,
    ));
    let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = budget.checkpoint(window.clone()).unwrap();
    let first = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
    assert_eq!(
        first,
        "ELF program-header table is 114688 bytes; limit is 65536"
    );
    assert_eq!(budget.attempted_io_bytes(), 64);
    let second = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
    assert_eq!(second, first);
    assert_eq!(
        budget.attempted_io_bytes(),
        64,
        "the cached refusal rereads nothing"
    );
    assert_eq!(budget.work_units_count(), 0);
    budget.finish_scan(scan).unwrap();
    budget.finish_window(window).unwrap();
}

/// C1: pre-parse format refusals cache per file identity like
/// table caps: Mach-O and big-endian twins each refuse once on the
/// header probe, then reread nothing.
#[test]
fn inventory_format_refusal_is_cached_per_file_identity() {
    let dir = tempfile::tempdir().unwrap();
    for (name, writer, expected) in [
        (
            "tiny-macho",
            write_tiny_macho as fn(&Path),
            "not an ELF object (MachO)",
        ),
        (
            "tiny-bigendian.so",
            write_tiny_bigendian_elf as fn(&Path),
            "not a little-endian ELF object",
        ),
    ] {
        let path = dir.path().join(name);
        writer(&path);
        let file = File::open(&path).unwrap();
        assert!(
            crate::discovery::identity::stat_names_the_bytes(&file),
            "the lane TMPDIR must name one file per (device, inode)"
        );
        let key = object_key_of(&file);
        let mut budget = CaptureWorkBudget::for_inventory(inventory_limits(
            8 << 20,
            1 << 20,
            4096,
            32768,
            4096,
            512,
        ));
        let window = budget.begin_window(WindowId::new(1), u64::MAX).unwrap();
        let scan = budget.checkpoint(window.clone()).unwrap();
        let first = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
        assert_eq!(first, expected, "{name}");
        assert_eq!(budget.attempted_io_bytes(), 64, "{name}");
        let second = provider_facts_for(&file, key, &[], &mut budget).unwrap_err();
        assert_eq!(second, first, "{name}");
        assert_eq!(
            budget.attempted_io_bytes(),
            64,
            "the cached {name} refusal rereads nothing"
        );
        assert_eq!(budget.work_units_count(), 0, "{name}");
        budget.finish_scan(scan).unwrap();
        budget.finish_window(window).unwrap();
    }
}

/// The cgroup pass carry: export facts and gate refusals taken from
/// one budget are reused by the next pass's budget with zero reads,
/// while a changed pin (same inode, new size) misses and is read
/// again. Facts, not bytes: the second pass starts with a plain
/// empty budget plus the carried bundle.
#[test]
fn inventory_retained_file_facts_carry_reuse_and_re_read_a_changed_file() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let facts_path = dir.path().join("library.so");
    std::fs::copy("/bin/sh", &facts_path).unwrap();
    let refusal_path = dir.path().join("many-phdr.so");
    write_many_phdr_elf(&refusal_path, 2048);
    let facts_file = File::open(&facts_path).unwrap();
    let refusal_file = File::open(&refusal_path).unwrap();
    assert!(
        crate::discovery::identity::stat_names_the_bytes(&facts_file)
            && crate::discovery::identity::stat_names_the_bytes(&refusal_file),
        "the lane TMPDIR must name one file per (device, inode)"
    );
    let facts_key = object_key_of(&facts_file);
    let refusal_key = object_key_of(&refusal_file);
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let facts = provider_facts_for(&facts_file, facts_key, &[], &mut first).unwrap();
    assert!(first.attempted_io_bytes() > 0);
    let refusal = provider_facts_for(&refusal_file, refusal_key, &[], &mut first).unwrap_err();
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert_eq!(
        provider_facts_for(&facts_file, facts_key, &[], &mut second).unwrap(),
        facts
    );
    assert_eq!(
        provider_facts_for(&refusal_file, refusal_key, &[], &mut second).unwrap_err(),
        refusal
    );
    assert_eq!(
        second.attempted_io_bytes(),
        0,
        "carried facts and refusals reread nothing"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();

    // Same inode, larger size: the pin moved, so the entry misses.
    let original_key = InspectedFileKey::for_open_file(
        &facts_file,
        facts_key.device,
        facts_key.inode,
        pin_of(&facts_file).unwrap(),
    )
    .unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&facts_path)
        .unwrap()
        .write_all(&[0u8; 1024])
        .unwrap();
    let changed_key = InspectedFileKey::for_open_file(
        &facts_file,
        facts_key.device,
        facts_key.inode,
        pin_of(&facts_file).unwrap(),
    )
    .unwrap();
    assert_ne!(changed_key, original_key);
    assert!(
        second.elf_export_facts_for(&original_key).is_some(),
        "the unchanged entry is still carried"
    );
    assert!(
        second.elf_export_facts_for(&changed_key).is_none(),
        "a changed pin names no carried entry (an identity-only cache would serve stale facts)"
    );
    let window = second.begin_window(WindowId::new(2), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    let reread = provider_facts_for(&facts_file, facts_key, &[], &mut second).unwrap();
    assert!(
        second.attempted_io_bytes() > 0,
        "a changed pin is read again"
    );
    assert_eq!(reread.abi, facts.abi);
    assert_eq!(reread.exports, facts.exports);
    assert!(
        second.elf_export_facts_for(&changed_key).is_some(),
        "the re-read facts cache under the changed pin"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// A full carried cache still admits a new file: the insertion
/// reclaims a carried entry this pass did not touch, so the new
/// file's second lookup is a zero-read hit. Without recency
/// reclamation the full bundle refuses every new key and in-pass
/// deduplication degrades to the old per-pass-cache failure.
#[test]
fn inventory_full_carried_cache_reclaims_untouched_entries_for_a_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let limits = || inventory_limits(8 << 20, 1 << 20, 4096, 32768, 4096, 512);

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    let mut filled = Vec::new();
    for index in 0..4 {
        let path = dir.path().join(format!("filled-{index}.so"));
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = File::open(&path).unwrap();
        assert!(
            crate::discovery::identity::stat_names_the_bytes(&file),
            "the lane TMPDIR must name one file per (device, inode)"
        );
        let key = object_key_of(&file);
        provider_facts_for(&file, key, &[], &mut first).unwrap();
        filled.push((file, key));
    }
    let exports = first.retained_counts().exports;
    assert_eq!(exports, 4, "the first pass fills the 4-entry export map");
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();
    assert_eq!(carried.counts().export, 4, "the carried export map is full");

    let newcomer_path = dir.path().join("newcomer.so");
    std::fs::copy("/bin/sh", &newcomer_path).unwrap();
    let newcomer = File::open(&newcomer_path).unwrap();
    let newcomer_key = object_key_of(&newcomer);
    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    // Touch the carried file with the smallest cache key: plain
    // key-order eviction would pick exactly that entry first, so the
    // protection assertion cannot depend on inode allocation order.
    let (used_file, used_object_key, used_cache_key) = filled
        .iter()
        .map(|(file, object_key)| {
            let cache_key = InspectedFileKey::for_open_file(
                file,
                object_key.device,
                object_key.inode,
                pin_of(file).unwrap(),
            )
            .unwrap();
            (file, object_key, cache_key)
        })
        .min_by_key(|(_, _, cache_key)| *cache_key)
        .unwrap();
    let used = provider_facts_for(used_file, *used_object_key, &[], &mut second).unwrap();
    assert_eq!(second.attempted_io_bytes(), 0, "the carried file is a hit");
    let newcomer_facts = provider_facts_for(&newcomer, newcomer_key, &[], &mut second).unwrap();
    let first_cost = second.attempted_io_bytes();
    assert!(first_cost > 0, "the newcomer's first lookup reads it");
    assert_eq!(
        provider_facts_for(&newcomer, newcomer_key, &[], &mut second).unwrap(),
        newcomer_facts
    );
    assert_eq!(
        second.attempted_io_bytes(),
        first_cost,
        "a full carried cache must reclaim a dead entry and dedupe the newcomer"
    );
    assert_eq!(
        second.retained_counts().exports,
        4,
        "the newcomer replaced one carried entry, not grew the map"
    );
    assert_eq!(
        second.elf_export_facts_for(&used_cache_key),
        Some(used),
        "an entry this pass used is never reclaimed"
    );
    assert_eq!(
        second.retained_counts().bytes,
        second.retained_file_bytes_recount(),
        "reclamation keeps the retained byte counter exact"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}
