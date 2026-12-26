
/// The exact-address reader behind live publication, selection and
/// broad-pool validation accepts a mislabelled {3,2} 68-slot table and
/// brackets only its decoded prefix. The table is fabricated mid-mapping
/// in a private file-backed scratch mapping (the Fedora .data shape),
/// so the exact extent never spans and no neighbouring mapping can
/// merge into it mid-read; slots point at this binary's own text, tail
/// words mix mapped data with unmapped words so any use of slot 69+
/// refuses.
#[test]
fn exact_read_accepts_a_mislabelled_68_slot_prefix() {
    use std::os::fd::AsRawFd as _;
    static TAIL_DATA: u64 = 0x9e3779b97f4a7c15;
    fn scan1_anchor() {}
    let anchor = scan1_anchor as *const () as usize as u64;
    let data = &TAIL_DATA as *const u64 as usize as u64;
    assert_ne!(anchor, 0);
    assert_ne!(data, 0);
    const SCRATCH_LEN: usize = 65536;
    const TABLE_WORD_OFFSET: usize = 4096;
    let scratch = tempfile::NamedTempFile::new().unwrap();
    scratch.as_file().set_len(SCRATCH_LEN as u64).unwrap();
    // SAFETY: a private writable mapping of a held 64 KiB file, never
    // PROT_EXEC; unmapped before the file drops below.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            SCRATCH_LEN,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
            scratch.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let address = unsafe { (base as *mut u64).add(TABLE_WORD_OFFSET) } as u64;
    let words = unsafe { std::slice::from_raw_parts_mut(address as *mut u64, 105) };
    words[0] = 0x0203;
    for slot in words[1..69].iter_mut() {
        *slot = anchor;
    }
    // Fedora tail shape: an executable word first (the personality
    // routine), then mapped data words (typeinfo), then unmapped
    // words, which fail any slot-69+ use.
    words[69] = anchor;
    for slot in words[70..80].iter_mut() {
        *slot = data;
    }
    for (index, slot) in words[80..].iter_mut().enumerate() {
        *slot = 0x100 + index as u64;
    }
    let view = ProcessView::open(ProcessViewId::for_test(4242), std::process::id()).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let map_index = MapIndex::new(&maps).expect("the self maps snapshot is valid");
    let mut budget = CaptureWorkBudget::default();
    let result = Engine::read_exact_table_bracketed(
        &view,
        address,
        LinuxLayout::Lp64,
        &map_index,
        &mut budget,
        false,
    );
    // SAFETY: the mapping above is live and untouched by any other user.
    assert_eq!(unsafe { libc::munmap(base, SCRATCH_LEN) }, 0);
    let (_, table, bytes) = result.expect("the mislabelled prefix must validate");
    assert_eq!(table.version, (3, 2));
    assert_eq!(table.walk, "known_prefix");
    assert_eq!(table.entries.len(), 68);
    assert!(table.null_entries.is_empty());
    assert_eq!(
        bytes.len(),
        8 + 104 * 8,
        "the full extent is read, the prefix decoded"
    );
    assert!(
        table
            .entries
            .iter()
            .all(|entry| entry.object_path == table.entries[0].object_path),
        "every entry resolves into one executable object"
    );
}

struct LegacyPrefixBoundaryFixture {
    _scratch: tempfile::NamedTempFile,
    base: *mut libc::c_void,
    page: usize,
}

impl LegacyPrefixBoundaryFixture {
    fn new() -> Self {
        use std::os::fd::AsRawFd as _;
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        assert!(page >= 8 + 104 * 8);
        let scratch = tempfile::NamedTempFile::new().unwrap();
        scratch.as_file().set_len((2 * page) as u64).unwrap();
        // SAFETY: map two pages of a held private writable file. Drop
        // releases the mapping before the held file is closed.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                scratch.as_raw_fd(),
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        Self {
            _scratch: scratch,
            base,
            page,
        }
    }

    fn protect_tail(&self) {
        // SAFETY: the second page belongs to this live mapping.
        assert_eq!(
            unsafe {
                libc::mprotect(
                    self.base.cast::<u8>().add(self.page).cast(),
                    self.page,
                    libc::PROT_NONE,
                )
            },
            0
        );
    }

    fn write_table(&self, version_word: u64, slots: usize) -> u64 {
        fn anchor() {}
        let len = 8 + slots * 8;
        assert!(len <= self.page);
        // SAFETY: the table fits entirely within the first writable
        // page, ending exactly where the protected second page begins.
        let address = unsafe { self.base.cast::<u8>().add(self.page - len) } as u64;
        let words = unsafe { std::slice::from_raw_parts_mut(address as *mut u64, slots + 1) };
        words[0] = version_word;
        words[1..].fill(anchor as *const () as usize as u64);
        address
    }
}

impl Drop for LegacyPrefixBoundaryFixture {
    fn drop(&mut self) {
        // SAFETY: this fixture exclusively owns these two live pages.
        assert_eq!(unsafe { libc::munmap(self.base, 2 * self.page) }, 0);
    }
}

#[test]
fn exact_read_recovers_legacy_prefix_at_readable_mapping_boundary() {
    const TEST: &str =
        "discovery::engine::tests::exact_read_recovers_legacy_prefix_at_readable_mapping_boundary";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-exact-read") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let view = ProcessView::open(ProcessViewId::for_test(4243), std::process::id()).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    for allow_span in [false, true] {
        let address = fixture.write_table(0x0203, 68);
        let (_, table, bytes) = Engine::read_exact_table_bracketed(
            &view,
            address,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            allow_span,
        )
        .expect("a complete legacy table needs no readable extended tail");
        assert_eq!(table.version, (3, 2));
        assert_eq!(table.walk, "known_prefix");
        assert_eq!(table.entries.len(), 68);
        assert_eq!(bytes.len(), 552);

        for broken in [0usize, 67] {
            let word = unsafe { (address as *mut u64).add(broken + 1) };
            let original = unsafe { *word };
            unsafe { *word = 1 };
            let result = Engine::read_exact_table_bracketed(
                &view,
                address,
                LinuxLayout::Lp64,
                &map_index,
                &mut CaptureWorkBudget::default(),
                allow_span,
            );
            unsafe { *word = original };
            assert!(matches!(result, Err(ExactReadRefusal::Undecodable)));
        }
        let incomplete = fixture.write_table(0x0203, 67);
        assert!(matches!(
            Engine::read_exact_table_bracketed(
                &view,
                incomplete,
                LinuxLayout::Lp64,
                &map_index,
                &mut CaptureWorkBudget::default(),
                allow_span,
            ),
            Err(ExactReadRefusal::Undecodable)
        ));
        for (word, version, slots) in [(0x0003, (3, 0), 92), (0x0203, (3, 2), 104)] {
            let address = fixture.write_table(word, slots);
            let (_, table, bytes) = Engine::read_exact_table_bracketed(
                &view,
                address,
                LinuxLayout::Lp64,
                &map_index,
                &mut CaptureWorkBudget::default(),
                allow_span,
            )
            .expect("the complete extended layout remains a full table");
            assert_eq!((table.version, table.walk), (version, "full"));
            assert_eq!(table.entries.len(), slots);
            assert_eq!(bytes.len(), 8 + slots * 8);
        }
    }
}

#[test]
fn exact_read_refuses_an_extended_mapping_changed_after_maps_a() {
    const TEST: &str =
        "discovery::engine::tests::exact_read_refuses_an_extended_mapping_changed_after_maps_a";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-extended-map") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    let address = fixture.write_table(0x0203, 68);
    let view = ProcessView::open(ProcessViewId::for_test(4244), std::process::id()).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    fixture.protect_tail();
    // /proc/self/mem can read through PROT_NONE; the maps-B bracket,
    // rather than a content-read failure, must reject this changed map.
    assert!(matches!(
        Engine::read_exact_table_bracketed(
            &view,
            address,
            LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            false,
        ),
        Err(ExactReadRefusal::Unstable)
    ));
}

#[test]
fn legacy_prefix_publication_refuses_changed_or_overlong_carried_pointers() {
    const TEST: &str = "discovery::engine::tests::legacy_prefix_publication_refuses_changed_or_overlong_carried_pointers";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-overlong-ptrs") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let address = fixture.write_table(0x0203, 68);
    let view = ProcessView::open(ProcessViewId::for_test(4245), std::process::id()).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let map_index = MapIndex::new(&maps).unwrap();
    let hooks = HookRegistry::builtin();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = hooks.id("C_GetFunctionList").unwrap();
    record.pid_tgid = u64::from(std::process::id()) << 32;
    record.table_ptr = address;
    record.version_major = 3;
    record.version_minor = 2;
    record.pointers_attempted = 68;
    record.completed_prefix = 68;
    record.usable_n = 68;
    record.pointers[..68]
        .copy_from_slice(unsafe { std::slice::from_raw_parts((address as *const u64).add(1), 68) });
    assert!(valid_discovery_record(&record));
    let lower = |record: &DiscoveryRecord| {
        lower_heap_publication_record(
            &view,
            &map_index,
            &hooks,
            record,
            &[],
            &mut CaptureWorkBudget::default(),
            None,
        )
        .unwrap()
    };
    let HeapLowerOutcome::Admitted(module, _) = lower(&record) else {
        panic!("matching carried legacy pointers must validate");
    };
    assert_eq!(module.tables[0].entries.len(), 68);
    assert_eq!(module.tables[0].walk, "full");

    let mut changed = record;
    changed.pointers[67] += 1;
    assert!(valid_discovery_record(&changed));
    assert!(matches!(
        lower(&changed),
        HeapLowerOutcome::Refused(
            "a published table changed between the probe capture and validation"
        )
    ));

    let mut overlong = record;
    overlong.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    overlong.symbol_id = hooks.id("C_GetInterfaceList").unwrap();
    overlong.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    overlong.announced_count = 1;
    overlong.pointers_attempted = 104;
    overlong.completed_prefix = 104;
    overlong.usable_n = 104;
    assert!(valid_discovery_record(&overlong));
    assert!(matches!(
        lower(&overlong),
        HeapLowerOutcome::Refused(
            "a published table changed between the probe capture and validation"
        )
    ));
}

fn compatibility_publication_record(address: u64, word: u64, slots: usize) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = HookRegistry::builtin().id("C_GetFunctionList").unwrap();
    record.pid_tgid = u64::from(std::process::id()) << 32;
    record.table_ptr = address;
    record.version_major = word as u8;
    record.version_minor = (word >> 8) as u8;
    record.pointers_attempted = 68;
    record.completed_prefix = slots as u8;
    record.usable_n = slots as u8;
    if slots < 68 {
        record.status_flags = p11scope_ebpf_common::DISCOVERY_STATUS_READ_FAILURE;
    }
    record.pointers[..slots].copy_from_slice(unsafe {
        std::slice::from_raw_parts((address as *const u64).add(1), slots)
    });
    assert!(valid_discovery_record(&record));
    record
}

fn compatibility_lower_self(record: &DiscoveryRecord) -> ScannedModule {
    let view = ProcessView::open(ProcessViewId::for_test(4300), std::process::id()).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let index = MapIndex::new(&maps).unwrap();
    match lower_heap_publication_record(
        &view,
        &index,
        &HookRegistry::builtin(),
        record,
        &[],
        &mut CaptureWorkBudget::default(),
        None,
    )
    .unwrap()
    {
        HeapLowerOutcome::Admitted(module, _) => module,
        HeapLowerOutcome::Refused(reason) => panic!("acquired table was discarded: {reason}"),
        HeapLowerOutcome::Unowned(..) => panic!("the actual file owner is available"),
    }
}

/// What `C_GetFunctionList` returned, as the engine files it: `table` is what
/// was read at the returned address.
pub(crate) fn returned_function_list(
    key: ObjectKey,
    path: &str,
    table: crate::discovery::scan::ScannedTable,
) -> ScannedModule {
    let word = u64::from(table.version.0) | u64::from(table.version.1) << 8;
    let mut words = vec![1u64; 69];
    words[0] = word;
    let record = compatibility_publication_record(words.as_ptr() as u64, word, 68);
    assert_eq!(record.kind, DISCOVERY_KIND_FUNCTION_LIST_RETURN);
    let view = ProcessView::open(ProcessViewId::for_test(4301), std::process::id()).unwrap();
    publication_module(&view, &record, "C_GetFunctionList", key, path.into(), table)
}

#[test]
fn acquired_legacy_extent_is_independent_of_version_and_physical_tail() {
    const TEST: &str = "discovery::engine::tests::acquired_legacy_extent_is_independent_of_version_and_physical_tail";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-extent-version") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    for word in [
        0x2802u64,
        0x0003,
        0x0103,
        0x0203,
        0xe707,
        0xa5a5_0000_0000_0203,
    ] {
        for physical in [68usize, 92, 104] {
            let address = fixture.write_table(word, physical);
            let record = compatibility_publication_record(address, word, 68);
            let module = compatibility_lower_self(&record);
            let table = &module.tables[0];
            assert_eq!(table.version, (word as u8, (word >> 8) as u8));
            assert_eq!(
                table.entries.len(),
                68,
                "{word:#x}/{physical}: legacy extent"
            );
            assert_eq!(table.decoded_slot_count(), 68);
            assert_eq!(table.walk, "full", "complete typed legacy observation");
            assert!(
                table.extension_impossible,
                "{word:#x}: what C_GetFunctionList returns ends at 68 functions"
            );
            // The same bytes from the new getter may be the start of a longer
            // table: nothing says that they end there.
            let mut by_interface = record;
            by_interface.kind = DISCOVERY_KIND_INTERFACE_RETURN;
            by_interface.name_class = DISCOVERY_NAME_EXACT_STANDARD;
            let mut start = table.clone();
            start.extension_impossible = false;
            let view = ProcessView::open(module.view, std::process::id()).unwrap();
            let opened = publication_module(
                &view,
                &by_interface,
                "C_GetInterface",
                module.key,
                module.path.clone(),
                start,
            );
            assert!(!opened.tables[0].extension_impossible, "{word:#x}");
        }
    }
}

#[test]
fn acquired_sparse_legacy_keeps_first_middle_and_last_ordinals() {
    const TEST: &str =
        "discovery::engine::tests::acquired_sparse_legacy_keeps_first_middle_and_last_ordinals";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-sparse") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    for ordinal in [0usize, 27, 67] {
        let address = fixture.write_table(0x2802, 68);
        let words = unsafe { std::slice::from_raw_parts_mut(address as *mut u64, 69) };
        let target = words[ordinal + 1];
        words[1..].fill(0);
        words[ordinal + 1] = target;
        let module =
            compatibility_lower_self(&compatibility_publication_record(address, 0x2802, 68));
        let table = &module.tables[0];
        assert_eq!(table.entries.len(), 1);
        assert_eq!(
            table.entries[0].name,
            pkcs11_module::function_name(ordinal).unwrap()
        );
        assert_eq!(table.null_entries.len(), 67);
        assert!(table.unpinned.is_empty());
    }
}

#[test]
fn acquired_all_null_legacy_is_an_empty_table_observation() {
    const TEST: &str =
        "discovery::engine::tests::acquired_all_null_legacy_is_an_empty_table_observation";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-all-null") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let address = fixture.write_table(0xe707, 68);
    unsafe { std::slice::from_raw_parts_mut((address as *mut u64).add(1), 68) }.fill(0);
    let module = compatibility_lower_self(&compatibility_publication_record(address, 0xe707, 68));
    assert_eq!(module.tables.len(), 1);
    assert!(module.tables[0].entries.is_empty());
    assert_eq!(module.tables[0].null_entries.len(), 68);
    assert!(module.tables[0].unpinned.is_empty());
    assert_eq!(module.tables[0].walk, "full");
}

#[test]
fn acquired_short_legacy_keeps_completed_words_without_inventing_null_tail() {
    const TEST: &str = "discovery::engine::tests::acquired_short_legacy_keeps_completed_words_without_inventing_null_tail";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-short") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    for count in [1usize, 3, 67] {
        let address = fixture.write_table(0xe707, count);
        let module =
            compatibility_lower_self(&compatibility_publication_record(address, 0xe707, count));
        let table = &module.tables[0];
        assert_eq!(table.entries.len(), count);
        assert_eq!(table.decoded_slot_count(), count);
        assert!(table.null_entries.is_empty(), "missing words are not NULLs");
        assert_eq!(table.walk, "known_prefix");
    }
}

#[test]
fn acquired_legacy_keeps_good_targets_around_invalid_words() {
    const TEST: &str =
        "discovery::engine::tests::acquired_legacy_keeps_good_targets_around_invalid_words";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-good-around-invalid") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    for broken in [5usize, 67] {
        let address = fixture.write_table(0x2802, 68);
        unsafe { *(address as *mut u64).add(broken + 1) = 1 };
        let module =
            compatibility_lower_self(&compatibility_publication_record(address, 0x2802, 68));
        let table = &module.tables[0];
        assert_eq!(table.entries.len(), 67);
        assert_eq!(table.unpinned.len(), 1);
        assert_eq!(
            table.unpinned[0].subject,
            pkcs11_module::function_name(broken).unwrap()
        );
        assert!(table.null_entries.is_empty(), "invalid is not NULL");
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            table
                .entries
                .iter()
                .any(|entry| entry.name == "C_Initialize")
        );
        if broken == 5 {
            assert!(
                table
                    .entries
                    .iter()
                    .any(|entry| entry.name == "C_WaitForSlotEvent")
            );
        }
    }
}

#[test]
fn raw_scan_recovers_sparse_partial_table_with_independent_exports() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("provider.so");
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/provider-compatibility.c");
    assert!(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-std=c11", "-O0"])
            .arg(&fixture)
            .arg("-o")
            .arg(&library)
            .status()
            .unwrap()
            .success()
    );
    let loader_source = dir.path().join("loader.c");
    std::fs::write(
        &loader_source,
        r#"
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) return 1;
    unsigned long (*get)(void **) = dlsym(h, "C_GetFunctionList");
    void *table = 0;
    if (!get || get(&table)) return 2;
    printf("%p\n", table);
    fflush(stdout);
    char byte;
    (void)read(STDIN_FILENO, &byte, 1);
    return 0;
}
"#,
    )
    .unwrap();
    let loader = dir.path().join("loader");
    assert!(
        Command::new("cc")
            .arg(&loader_source)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader)
            .status()
            .unwrap()
            .success()
    );
    let mut child = ChildGuard(
        Command::new(&loader)
            .arg(&library)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut address = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = u64::from_str_radix(address.trim().trim_start_matches("0x"), 16).unwrap();
    let view = ProcessView::open(ProcessViewId::for_test(4301), child.0.id()).unwrap();
    let hooks = HookRegistry::builtin();
    let outcome = crate::discovery::scan::scan_process_view(
        &ScanRequest {
            pid: child.0.id(),
            hints: &[],
            hooks: &hooks,
        },
        &view,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    let table = outcome
        .modules()
        .iter()
        .flat_map(|module| &module.tables)
        .find(|table| table.address == address)
        .unwrap_or_else(|| {
            panic!(
                "independently exported sparse table was discarded: {:?}",
                outcome.skipped()
            )
        });
    assert_eq!(
        table
            .entries
            .iter()
            .map(|entry| entry.name)
            .collect::<Vec<_>>(),
        ["C_Initialize", "C_WaitForSlotEvent"]
    );
    assert_eq!(table.unpinned.len(), 1);
    assert_eq!(table.null_entries.len(), 65);
    assert_eq!(table.walk, "known_prefix");
    assert!(!table.live_return && !table.manifest_supported);
}

/// The tables-scan finished flag from a real scan: a default-budget scan
/// of a loader child finishes the provider module, while a starved
/// per-operation allowance leaves it unfinished behind the I/O ceiling's
/// named gap (v0.8.0: no whole-size gate; reads degrade incrementally).
/// A work ceiling cannot twin the failure leg here: any mid-scan stop
/// fails the maps-B bracket and drops every module, so no stopped module
/// is observable.
#[test]
fn raw_scan_tables_scan_finished_and_skipped_unfinished() {
    use std::process::{Command, Stdio};
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("provider.so");
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/provider-compatibility.c");
    assert!(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-std=c11", "-O0", "-DCOMPAT_FAT_DATA"])
            .arg(&fixture)
            .arg("-o")
            .arg(&library)
            .status()
            .unwrap()
            .success()
    );
    let loader_source = dir.path().join("loader.c");
    std::fs::write(
        &loader_source,
        r#"
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) return 1;
    unsigned long (*get)(void **) = dlsym(h, "C_GetFunctionList");
    void *table = 0;
    if (!get || get(&table)) return 2;
    printf("%p\n", table);
    fflush(stdout);
    char byte;
    (void)read(STDIN_FILENO, &byte, 1);
    return 0;
}
"#,
    )
    .unwrap();
    let loader = dir.path().join("loader");
    assert!(
        Command::new("cc")
            .arg(&loader_source)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader)
            .status()
            .unwrap()
            .success()
    );
    let mut child = ChildGuard(
        Command::new(&loader)
            .arg(&library)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    {
        use std::io::{BufRead as _, BufReader};
        let mut address = String::new();
        BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
    }
    let hooks = HookRegistry::builtin();
    let scan = |budget: &mut CaptureWorkBudget| {
        let view = ProcessView::open(ProcessViewId::for_test(4301), child.0.id()).unwrap();
        crate::discovery::scan::scan_process_view(
            &ScanRequest {
                pid: child.0.id(),
                hints: &[],
                hooks: &hooks,
            },
            &view,
            budget,
        )
        .unwrap()
    };
    let mut budget = CaptureWorkBudget::default();
    let outcome = scan(&mut budget);
    let provider = outcome
        .modules()
        .iter()
        .find(|module| module.path.ends_with("provider.so"))
        .expect("the default scan reaches the provider module");
    assert_eq!(provider.tables.len(), 1, "the fat BSS adds no table");
    assert!(
        provider.tables_scan_finished,
        "a default-budget scan finishes the provider tables scan"
    );
    assert_eq!(budget.stopped_reason(), None);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 100 * 1024,
        ..ScanLimits::default()
    });
    let outcome = scan(&mut budget);
    let provider = outcome
        .modules()
        .iter()
        .find(|module| module.path.ends_with("provider.so"))
        .expect("a degraded module is still reported");
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.subject.ends_with("provider.so")
                && skip.reason.contains("per-object I/O allowance reached")),
        "the starved allowance keeps the named gap: {:?}",
        outcome.skipped()
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .all(|skip| !skip.reason.contains("too_large")),
        "no size wording may remain: {:?}",
        outcome.skipped()
    );
    assert!(
        !provider.tables_scan_finished,
        "a degraded tables scan reports unfinished"
    );
}
