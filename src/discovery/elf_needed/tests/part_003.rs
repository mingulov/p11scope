
#[test]
fn elf_needed_strtab_offset_overflow_is_malformed() {
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    // PT_LOAD p_offset overflows u64 once the in-range vaddr delta
    // is added; every surrounding span stays small and valid.
    patch_le64(&mut bytes, 72, u64::MAX - 50);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 112 + 64, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_strtab_span_past_load_end_is_malformed() {
    // Overlong by 100: the span starts in-range but ends past the
    // load's file-backed range.
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    patch_le64(&mut bytes, 216, 14 + 100);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 112 + 64, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_strtab_wildly_overlong_strsz_is_malformed() {
    // 8 MiB of string table claimed inside a ~254-byte load: the
    // span check refuses before the byte budget is even consulted.
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    patch_le64(&mut bytes, 216, 8 * 1024 * 1024);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 112 + 64, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_strtab_span_checked_32bit() {
    let mut spec = ElfSpec::exe(&[b"libprov.so.1"]);
    spec.bits32 = true;
    spec.vaddr_bias = 0x0804_8000;
    let mut bytes = build_elf(&spec);
    patch_le32(&mut bytes, 136, 14 + 100);
    let (result, charge) = read_fixture(&bytes);
    assert_eq!(result, Err(ElfReadFailure::Malformed));
    assert_eq!(charge, 64 + 64 + 32, "refused strtab span charges nothing");
}

#[test]
fn elf_needed_malformed_strtab_stays_unknown_uncached() {
    let mut bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    patch_le64(&mut bytes, 72, u64::MAX - 50);
    let dir = tempfile::tempdir().unwrap();
    let exe = write_elf(dir.path(), "badstr", &bytes);
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.learn_scan_path(record_identity_of(&exe), &exe);
    let id = record_identity_of(&exe);
    assert_eq!(state.analyze_executable(id), StaticHint::Unknown);
    assert_eq!(state.verdicts_len_for_test(), 0);
    assert_eq!(state.analyses_run_for_test(), 1);
    assert_eq!(state.analyze_executable(id), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 2, "unknown is never cached");
}

fn exec_record(pid: u32, kind: u8, binding_id: u64) -> DiscoveryRecord {
    let mut pointers = [0u64; p11scope_ebpf_common::DISCOVERY_POINTERS];
    pointers[0] = 0xD0;
    pointers[1] = 0xE1;
    DiscoveryRecord {
        hook_ts_ns: 900,
        pid_tgid: (u64::from(pid) << 32) | u64::from(pid),
        table_ptr: 0,
        interface_flags: 0,
        pointers,
        kind,
        case_id: 0,
        interface_index: 0,
        name_class: 0,
        status_flags: 0,
        usable_n: 0,
        pointers_attempted: 0,
        completed_prefix: 0,
        version_major: 0,
        version_minor: 0,
        selection_version_class: 0,
        reserved_zero: [0],
        symbol_id: 0,
        announced_count: 0,
        reserved_tail_zero: [0; 4],
        send_signal_rc: 0,
        return_rv: 0,
        request_flags: 0,
        binding_id,
    }
}

#[test]
fn exec_stash_seeds_only_on_bounded_ticket() {
    use p11scope_ebpf_common::{DISCOVERY_KIND_EXEC, IMAGE_IDENTITY_TICKET_LIMIT};
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    // An over-limit ticket must not seed the stash.
    state.note_exec_record(&exec_record(
        4242,
        DISCOVERY_KIND_EXEC,
        IMAGE_IDENTITY_TICKET_LIMIT + 1,
    ));
    assert!(state.stash.is_empty(), "over-limit ticket must not seed");
    // Zero still seeds nothing (existing rule preserved).
    state.note_exec_record(&exec_record(4243, DISCOVERY_KIND_EXEC, 0));
    assert!(state.stash.is_empty(), "zero ticket must not seed");
    // A non-EXEC kind never seeds, even with a nonzero word.
    state.note_exec_record(&exec_record(4244, DISCOVERY_KIND_EXEC + 1, 7));
    assert!(state.stash.is_empty(), "non-EXEC record must not seed");
    // The boundary ticket seeds with the record's exe words.
    state.note_exec_record(&exec_record(
        4245,
        DISCOVERY_KIND_EXEC,
        IMAGE_IDENTITY_TICKET_LIMIT,
    ));
    let stashed = state.stash.get(&4245).expect("boundary ticket seeds");
    assert_eq!(
        (stashed.id.words(), stashed.exec_ts_ns),
        ((0xD0, 0xE1), 900)
    );
}

// 7.10b: under aggregate policy (`--mode metrics`) the kernel
// stamps no EXEC ticket, so an opted-in stash seeds from the
// EXEC's exe words and the gap exit classifies a real hint —
// the same join strength via admission plus timestamp ordering
// and consume-once.
#[test]
fn aggregate_ticketless_exec_seeds_the_stash() {
    use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libagg.so.1",
        &build_elf(&ElfSpec::lib(b"libagg.so.1", &[])),
    );
    let exe = write_elf(
        dir.path(),
        "aexe",
        &build_elf(&ElfSpec::exe(&[b"libagg.so.1"])),
    );
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_seed_without_ticket(true);
    state.set_watched_for_test(vec![watched(&provider, b"libagg.so.1")]);
    state.learn_scan_path(record_identity_of(&exe), &exe);
    let id = record_identity_of(&exe);
    let mut exec = exec_record(4242, DISCOVERY_KIND_EXEC, 0);
    (exec.pointers[0], exec.pointers[1]) = id.words();
    exec.hook_ts_ns = 100;
    state.note_exec_record(&exec);
    assert!(
        state.stash.contains_key(&4242),
        "ticketless aggregate EXEC must seed"
    );
    let mut exit = exec_record(4242, DISCOVERY_KIND_EXEC, 0);
    exit.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    exit.hook_ts_ns = 200;
    assert_eq!(state.classify_gap(&exit), StaticHint::LinksProvider);
    assert_eq!(state.hints().links_provider, 1);
    assert_eq!(state.hints().total(), 1);
}

// 7.10b guard: without the aggregate opt-in, a ticketless EXEC
// still seeds nothing — the qualified Detailed rule is unchanged.
#[test]
fn detailed_ticketless_exec_still_refuses_the_stash() {
    use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.note_exec_record(&exec_record(4242, DISCOVERY_KIND_EXEC, 0));
    assert!(
        state.stash.is_empty(),
        "Detailed ticketless EXEC must not seed"
    );
    let mut exit = exec_record(4242, DISCOVERY_KIND_EXEC, 0);
    exit.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    exit.hook_ts_ns = 200;
    assert_eq!(state.classify_gap(&exit), StaticHint::Unknown);
    assert_eq!(state.analyses_run_for_test(), 0);
}

/// Files of two btrfs subvolumes can have one pair of kernel numbers. A record
/// of that pair then names neither: also not the one learned first, and also
/// not when its hint is already known.
#[test]
fn a_pair_that_two_files_share_reads_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let provider = write_elf(
        dir.path(),
        "libprov.so.1",
        &build_elf(&ElfSpec::lib(b"libprov.so.1", &[])),
    );
    let linked = write_elf(
        dir.path(),
        "linked",
        &build_elf(&ElfSpec::exe(&[b"libprov.so.1"])),
    );
    let other = write_elf(dir.path(), "other", &build_elf(&ElfSpec::exe(&[])));
    let (first, second) = (File::open(&linked).unwrap(), File::open(&other).unwrap());
    let shared = record_identity_of(&linked);
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    state.set_watched_for_test(vec![watched(&provider, b"libprov.so.1")]);
    // The kernel's answer for the second file, as for a second subvolume.
    let meta = second.metadata().unwrap();
    let seen = (StatFileId::from_metadata(&meta), pin_from_metadata(&meta));
    state.kernel_ids.insert(seen, shared);

    assert_eq!(state.kernel_id(&first), Some(shared));
    state.learn_scan_path(shared, &linked);
    assert_eq!(state.analyze_executable(shared), StaticHint::LinksProvider);
    // The same file again changes nothing.
    assert_eq!(state.kernel_id(&first), Some(shared));
    assert_eq!(state.analyze_executable(shared), StaticHint::LinksProvider);

    assert_eq!(state.kernel_id(&second), None);
    assert_eq!(state.analyze_executable(shared), StaticHint::Unknown);
    assert_eq!(state.kernel_id(&first), None);
    assert_eq!(state.analyze_executable(shared), StaticHint::Unknown);
}

/// A started program is recorded under the numbers the kernel has for its
/// file, which are those of a maps row. On btrfs `fstat` shows another device.
#[test]
fn a_program_is_learned_under_the_numbers_the_kernel_records() {
    let own = std::process::id();
    let view = ProcessView::open(crate::process::ProcessViewId::for_test(4305), own).unwrap();
    let mut state = ExtensiveState::new();
    state.set_enabled(true);
    learn_view_exe(&mut state, &view);
    let program = std::fs::read_link("/proc/self/exe").unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let named = |row: &&scopekit_procfs::maps::MapEntry| {
        row.raw_path.as_deref() == Some(program.as_os_str().as_bytes())
    };
    let row = maps.iter().find(named).expect("the program is mapped");
    // The two words of the record: the device as the kernel packs it.
    let device = (row.device.major << 20) | row.device.minor;
    let recorded = KernelExeId::from_record(device, row.inode);
    assert!(
        state.path_cache.contains_key(&recorded),
        "learned {:?}, the kernel records {recorded:?}",
        state.path_cache.keys()
    );
}
