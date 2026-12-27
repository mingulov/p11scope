
/// Broad-pool stride mismatch clears the finished flag: when the pool's
/// first table validates short of the 840-byte recipe, the pool
/// contributes nothing and the sweep's finished verdict must not survive.
/// The child poisons the page past the 552-byte legacy prefix after the
/// sweep (two-phase handshake), so the probe reads the prefix alone. The
/// unpoisoned twin validates the full table and refuses unfinished
/// through the ordinary added/refused tail instead.
#[test]
fn broad_pool_stride_mismatch_clears_tables_scan_finished() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    const POOL_SOURCE: &str = r#"
/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>

#ifndef POOL_PAD_BYTES
#define POOL_PAD_BYTES 0
#endif

/* .data pad the test sizes so the pool's page offset lands a page
 * boundary inside (pool+551, pool+840]. Fully nonzero: the compiler
 * demotes a mostly-zero array to BSS, which would not shift the pool. */
static char pool_pad[POOL_PAD_BYTES + 1] = { [0 ... POOL_PAD_BYTES] = 1 };

static void *slot_target(void) { return 0; }

/* One valid {3,2} table plus zero tables: 64 contiguous 840-byte tables,
 * the fixed-family pool contract. Slack keeps pool+53760 strictly inside
 * the load for the symbol lookup. */
typedef struct {
    uint64_t header;
    void *slots[104];
} PoolTable;

PoolTable p11scope_fixed[64] = {
    [0] = { .header = UINT64_C(0x0203), .slots = { [0 ... 103] = slot_target } },
};

static char pool_slack[8192] = { [0 ... 8191] = 2 };

uintptr_t C_GetFunctionList(void **out) {
    *out = 0;
    return 0;
}
"#;
    const LOADER_SOURCE: &str = r#"
/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 9;
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) return 1;
    void *pool = dlsym(h, "p11scope_fixed");
    if (!pool) return 2;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return 3;
    if (!strcmp(argv[2], "phase")) {
        printf("%p %ld\n", pool, page);
        return 0;
    }
    printf("%p\n", pool);
    fflush(stdout);
    char byte;
    if (read(STDIN_FILENO, &byte, 1) != 1) return 6;
    if (!strcmp(argv[2], "twophase")) {
        unsigned long mask = ~((unsigned long)page - 1);
        unsigned long poison = ((unsigned long)pool + 840) & mask;
        unsigned long prefix = ((unsigned long)pool + 551) & mask;
        if (poison <= prefix) return 4;
        if (mprotect((void *)poison, (size_t)page, PROT_NONE)) return 5;
        printf("poisoned %p\n", (void *)poison);
        fflush(stdout);
        if (read(STDIN_FILENO, &byte, 1) != 1) return 6;
    }
    return 0;
}
"#;
    let dir = tempfile::tempdir().unwrap();
    let pool_c = dir.path().join("pool.c");
    std::fs::write(&pool_c, POOL_SOURCE).unwrap();
    let loader_c = dir.path().join("loader.c");
    std::fs::write(&loader_c, LOADER_SOURCE).unwrap();
    let loader = dir.path().join("loader");
    assert!(
        Command::new("cc")
            .arg(&loader_c)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader)
            .status()
            .unwrap()
            .success()
    );
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    assert!(page > 840);
    // Feasible pool page offsets: a page boundary strictly inside
    // (pool+551, pool+840], so the poison page holds extent bytes but no
    // prefix byte.
    let feasible: Vec<usize> = (0..page)
        .filter(|offset| (offset + 840) / page > (offset + 551) / page)
        .collect();
    assert!(!feasible.is_empty());
    let target = feasible[feasible.len() / 2];
    // Tune the .data pad so the pool lands mid-window; the layout is
    // measured, never assumed. Page offsets survive ASLR (mmap aligns),
    // so the tuned build serves every child below.
    let library = dir.path().join("pool.so");
    let compile = |pad: usize| {
        assert!(
            Command::new("cc")
                .args(["-shared", "-fPIC", "-std=c11", "-O0"])
                .arg(format!("-DPOOL_PAD_BYTES={pad}"))
                .arg(&pool_c)
                .arg("-o")
                .arg(&library)
                .status()
                .unwrap()
                .success()
        );
    };
    let phase = || -> usize {
        let output = Command::new(&loader)
            .arg(&library)
            .arg("phase")
            .output()
            .unwrap();
        assert!(output.status.success(), "phase child failed: {output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let mut words = text.split_whitespace();
        let pool =
            u64::from_str_radix(words.next().unwrap().trim().trim_start_matches("0x"), 16).unwrap();
        let child_page: usize = words.next().unwrap().trim().parse().unwrap();
        assert_eq!(child_page, page);
        (pool as usize) % page
    };
    let mut pad = 0;
    compile(pad);
    let mut offset = phase();
    for _ in 0..2 {
        if feasible.contains(&offset) {
            break;
        }
        pad += ((target + page - offset) % page + 7) & !7;
        compile(pad);
        offset = phase();
    }
    assert!(
        feasible.contains(&offset),
        "the pool phase missed its window: {offset:#x}"
    );
    // Experiment: a clean sweep, then the poisoned broad pass.
    let mut child = ChildGuard(
        Command::new(&loader)
            .arg(&library)
            .arg("twophase")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut lines = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    lines.read_line(&mut line).unwrap();
    let pool = u64::from_str_radix(line.trim().trim_start_matches("0x"), 16).unwrap() as usize;
    assert!(
        feasible.contains(&(pool % page)),
        "the experiment child missed the tuned window"
    );
    let view = ProcessView::open(ProcessViewId::for_test(4302), child.0.id()).unwrap();
    let hooks = HookRegistry::builtin();
    let mut budget = CaptureWorkBudget::default();
    let outcome = crate::discovery::scan::scan_process_view(
        &ScanRequest {
            pid: child.0.id(),
            hints: &[],
            hooks: &hooks,
        },
        &view,
        &mut budget,
    )
    .unwrap();
    let mut modules = match outcome {
        ScanOutcome::Scanned { modules, .. } | ScanOutcome::Unavailable { modules, .. } => modules,
    };
    let provider = modules
        .iter()
        .find(|module| module.path.ends_with("pool.so"))
        .expect("the sweep finds the pool provider");
    assert_eq!(provider.tables.len(), 1, "the sweep decodes table 0");
    assert_eq!(provider.tables[0].address, pool as u64);
    assert!(provider.tables_scan_finished, "the clean sweep finishes");
    assert_eq!(budget.stopped_reason(), None);
    // Poison now; the sweep above never saw it.
    child.0.stdin.as_mut().unwrap().write_all(b"x").unwrap();
    line.clear();
    lines.read_line(&mut line).unwrap();
    let poison = u64::from_str_radix(
        line.trim()
            .strip_prefix("poisoned ")
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap() as usize;
    assert!(
        poison / page > (pool + 551) / page,
        "the poison page holds no prefix byte"
    );
    assert!(
        (pool + 840) / page == poison / page,
        "the poison page breaks the 840-byte extent"
    );
    let mut counters = DiscoveryCounters::default();
    broad_fixed_pool_pass(&view, &mut modules, &mut budget, &mut counters);
    assert!(
        counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("not the 840-byte recipe")),
        "the pool probe hit the stride mismatch: {:?}",
        counters.object_skips
    );
    let provider = modules
        .iter()
        .find(|module| module.path.ends_with("pool.so"))
        .expect("the pool provider survives the broad pass");
    assert!(
        !provider
            .tables
            .iter()
            .any(|table| table.address == pool as u64),
        "the stride mismatch drops the pool table"
    );
    assert!(
        !provider.tables_scan_finished,
        "a stride mismatch clears the finished flag"
    );
    drop(child);
    // Control: no poison — the full table validates and the ordinary
    // added/refused tail reports unfinished instead.
    let mut child = ChildGuard(
        Command::new(&loader)
            .arg(&library)
            .arg("plain")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut lines = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    lines.read_line(&mut line).unwrap();
    let pool = u64::from_str_radix(line.trim().trim_start_matches("0x"), 16).unwrap() as usize;
    let view = ProcessView::open(ProcessViewId::for_test(4303), child.0.id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let outcome = crate::discovery::scan::scan_process_view(
        &ScanRequest {
            pid: child.0.id(),
            hints: &[],
            hooks: &hooks,
        },
        &view,
        &mut budget,
    )
    .unwrap();
    let mut modules = match outcome {
        ScanOutcome::Scanned { modules, .. } | ScanOutcome::Unavailable { modules, .. } => modules,
    };
    let provider = modules
        .iter()
        .find(|module| module.path.ends_with("pool.so"))
        .expect("the sweep finds the pool provider");
    assert_eq!(provider.tables.len(), 1, "the sweep decodes table 0");
    assert!(provider.tables_scan_finished, "the clean sweep finishes");
    let mut counters = DiscoveryCounters::default();
    broad_fixed_pool_pass(&view, &mut modules, &mut budget, &mut counters);
    assert!(
        !counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("not the 840-byte recipe")),
        "no stride mismatch without the poison: {:?}",
        counters.object_skips
    );
    let provider = modules
        .iter()
        .find(|module| module.path.ends_with("pool.so"))
        .expect("the pool provider survives the broad pass");
    assert!(
        provider
            .tables
            .iter()
            .any(|table| table.address == pool as u64),
        "the validated pool table stays"
    );
    assert!(
        !provider.tables_scan_finished,
        "the added/refused tail reports unfinished"
    );
    // A library that never holds still while it is read is named.
    touch_at_every_elf_read(library);
    let mut counters = DiscoveryCounters::default();
    broad_fixed_pool_pass(&view, &mut modules, &mut budget, &mut counters);
    crate::discovery::scan::hook_elf_reads_for_test(None);
    let rows = &counters.object_skips;
    assert!(
        rows.iter()
            .any(|row| row.reason.contains("the file changed every time it was read")),
        "{rows:?}"
    );
}

#[test]
fn acquired_interfaces_keep_the_observed_extent_across_version_labels() {
    const TEST: &str = "discovery::engine::tests::acquired_interfaces_keep_the_observed_extent_across_version_labels";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-version-labels") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    for word in [0x0003u64, 0x0103, 0x0203] {
        for physical in [68usize, 92, 104] {
            let address = fixture.write_table(word, physical);
            let mut record = compatibility_publication_record(address, word, 68);
            record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
            record.symbol_id = HookRegistry::builtin().id("C_GetInterfaceList").unwrap();
            record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
            record.announced_count = 1;
            record.pointers_attempted = physical as u8;
            record.completed_prefix = physical as u8;
            record.usable_n = physical as u8;
            record.pointers[..physical].copy_from_slice(unsafe {
                std::slice::from_raw_parts((address as *const u64).add(1), physical)
            });
            assert!(valid_discovery_record(&record));
            let module = compatibility_lower_self(&record);
            assert_eq!(
                module.tables[0].entries.len(),
                physical,
                "{word:#x}/{physical}"
            );
            assert_eq!(module.tables[0].decoded_slot_count(), physical);
            assert_eq!(module.tables[0].version, (word as u8, (word >> 8) as u8));
            if word == 0x0203 && physical == 92 {
                assert_eq!(module.tables[0].walk, "known_prefix");
            }
        }
    }
}

#[test]
fn acquired_invalid_word_changes_still_fail_carried_content_coherence() {
    const TEST: &str = "discovery::engine::tests::acquired_invalid_word_changes_still_fail_carried_content_coherence";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-invalid-word-change") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let address = fixture.write_table(0x2802, 68);
    unsafe { *(address as *mut u64).add(6) = 1 };
    let record = compatibility_publication_record(address, 0x2802, 68);
    unsafe { *(address as *mut u64).add(6) = 2 };
    let view = ProcessView::open(ProcessViewId::for_test(4302), std::process::id()).unwrap();
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let outcome = lower_heap_publication_record(
        &view,
        &MapIndex::new(&maps).unwrap(),
        &HookRegistry::builtin(),
        &record,
        &[],
        &mut CaptureWorkBudget::default(),
        None,
    )
    .unwrap();
    assert!(matches!(
        outcome,
        HeapLowerOutcome::Refused(
            "a published table changed between the probe capture and validation"
        )
    ));
}

#[test]
fn empty_anonymous_publication_with_ambiguous_owner_is_handled_as_an_observation() {
    struct Mapping(*mut libc::c_void);
    impl Drop for Mapping {
        fn drop(&mut self) {
            assert_eq!(unsafe { libc::munmap(self.0, 4096) }, 0);
        }
    }
    let mapping = Mapping(unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    });
    assert_ne!(mapping.0, libc::MAP_FAILED);
    let address = mapping.0 as u64;
    unsafe { *(address as *mut u64) = 0x2802 };
    let record = compatibility_publication_record(address, 0x2802, 68);
    let view = ProcessView::open(ProcessViewId::for_test(4303), std::process::id()).unwrap();
    let id = view.id();
    let mut first = midfinal_res3_provider_module(id, &[]);
    first.scanned.tables.clear();
    let mut second = first.clone();
    second.object = PinnedObjectId(101);
    second.scanned.key.inode += 1;
    second.scanned.path = "/another-provider.so".to_string();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.publish.modules = vec![first, second];
    let outcome = engine
        .process_export_record(
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(outcome, DiscoveryRecordOutcome::applied(false, true));
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "owner uncertainty is handled, not capture failure"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.tables.is_empty())
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.reason.contains("uncertain provider ownership")
            && skip
                .reason
                .contains("68 observed positions, 68 NULL, 0 usable targets")
    }));
}

/// The kernel gives the number of an ended process to a new one. A record the
/// old one left is not read in the memory of the new one (KI-20).
#[test]
fn a_record_from_before_the_process_began_is_not_its_own() {
    let own = std::process::id();
    let table = {
        let mut words = vec![0u64; 512];
        words[0] = 0x2802;
        words
    };
    let record_at = |hook_ts_ns: u64| {
        let mut engine = Engine::empty();
        let view = ProcessView::open(ProcessViewId::for_test(4304), own).unwrap();
        engine.view_table.views.push(view);
        let mut record = compatibility_publication_record(table.as_ptr() as u64, 0x2802, 68);
        record.hook_ts_ns = hook_ts_ns;
        engine
            .process_export_record(
                &record,
                &mut ScriptedSession::default(),
                &mut true,
                &mut PendingViewRetirements::new(),
            )
            .unwrap()
    };
    let now = crate::clock::monotonic_ns().unwrap();
    let born = crate::process::process_start_time(own).unwrap()
        * crate::discovery::pause::clock_tick_ns();
    let age = crate::clock::boot_ns().unwrap() - born;
    let not_retained = DiscoveryRecordOutcome::Rejected(RecordRejection::ExportNoRetainedView);
    assert_ne!(record_at(now), not_retained, "its own record");
    assert_eq!(
        record_at(now - age - 1_000_000_000),
        not_retained,
        "a record from one second before it began"
    );
}

#[test]
fn acquired_header_and_pointer_failure_keeps_completed_legacy_words() {
    const TEST: &str = "discovery::engine::tests::acquired_header_and_pointer_failure_keeps_completed_legacy_words";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-header-ptr-fail") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let address = fixture.write_table(0x0203, 1);
    // The producer saw one word but could read neither the header metadata
    // nor the next word. A later readable header is not a different payload.
    let record = compatibility_publication_record(address, 0, 1);
    let module = compatibility_lower_self(&record);
    assert_eq!(module.tables[0].entries.len(), 1);
    assert_eq!(module.tables[0].entries[0].name, "C_Initialize");
    assert_eq!(module.tables[0].walk, "known_prefix");
}

#[test]
fn acquired_unreadable_header_keeps_the_complete_observed_body() {
    const TEST: &str =
        "discovery::engine::tests::acquired_unreadable_header_keeps_the_complete_observed_body";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-unreadable-header") {
        return;
    }
    let fixture = LegacyPrefixBoundaryFixture::new();
    let address = unsafe { fixture.base.cast::<u8>().add(fixture.page - 8) } as u64;
    let target = self_export_fixture(ProcessViewId::for_test(4305)).2.pointers[0];
    let words = unsafe { std::slice::from_raw_parts_mut(address as *mut u64, 69) };
    words[0] = 0xe707;
    words[1..].fill(0);
    words[68] = target;
    assert_eq!(
        unsafe { libc::mprotect(fixture.base, fixture.page, libc::PROT_NONE) },
        0
    );
    let mut record = compatibility_publication_record(address, 0, 68);
    record.status_flags = p11scope_ebpf_common::DISCOVERY_STATUS_READ_FAILURE;
    let module = compatibility_lower_self(&record);
    let table = &module.tables[0];
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].name, "C_WaitForSlotEvent");
    assert_eq!(table.null_entries.len(), 67);
    assert_eq!(
        table.walk, "full",
        "metadata does not change the observed extent"
    );
    // The mandatory tuple is a placeholder; engine diagnostics disclose that
    // neither capture nor validation observed these metadata bytes.
    assert_eq!(table.version, (0, 0));
}

#[test]
fn failed_acquisition_keeps_targets_and_discloses_uncertain_metadata() {
    let (view, _maps, mut record) = self_export_fixture(ProcessViewId::for_test(0));
    record.version_major = 0;
    record.version_minor = 0;
    record.status_flags = p11scope_ebpf_common::DISCOVERY_STATUS_READ_FAILURE;
    record.completed_prefix = 1;
    record.usable_n = 1;
    record.pointers[1..].fill(0);
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = engine
        .process_export_record(
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(outcome.required_complete());
    assert_eq!(engine.publish.plan.slots.len(), 1, "the observed target survives");
    assert_eq!(
        engine.publish.modules[0].scanned.tables[0].version,
        (2, 40),
        "fresh metadata is factual"
    );
    assert_eq!(engine.intake.discovery_truncated, 0);
    assert!(engine.publish.counters.object_skips.iter().any(|skip|
        skip.reason.contains("read failure") && skip.reason.contains("1 completed")),
        "unread words are diagnosed separately from NULL");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("metadata")
                && skip.reason.contains("unavailable")
                && skip.reason.contains("placeholder")),
        "zero capture metadata is not claimed as observed version 0.0"
    );
}

#[test]
fn address_only_header_availability_distinguishes_observed_zero_from_placeholder() {
    const TEST: &str = "discovery::engine::tests::address_only_header_availability_distinguishes_observed_zero_from_placeholder";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-addr-only") {
        return;
    }
    for unavailable in [false, true] {
        let fixture = LegacyPrefixBoundaryFixture::new();
        let address = unsafe { fixture.base.cast::<u8>().add(fixture.page - 8) } as u64;
        let target = self_export_fixture(ProcessViewId::for_test(4306)).2.pointers[0];
        let words = unsafe { std::slice::from_raw_parts_mut(address as *mut u64, 69) };
        words.fill(0);
        words[68] = target;
        if unavailable {
            assert_eq!(
                unsafe { libc::mprotect(fixture.base, fixture.page, libc::PROT_NONE) },
                0
            );
        }
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
        record.pid_tgid = u64::from(std::process::id()) << 32;
        record.table_ptr = address;
        record.symbol_id = HookRegistry::builtin().id("C_GetInterfaceList").unwrap();
        record.name_class = DISCOVERY_NAME_OTHER;
        record.announced_count = 1;
        assert!(valid_discovery_record(&record));
        let view = ProcessView::open(ProcessViewId::for_test(4306), std::process::id()).unwrap();
        let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
        let mut engine = Engine::empty();
        let HeapLowerOutcome::Admitted(module, header_available) = lower_heap_publication_record(
            &view,
            &MapIndex::new(&maps).unwrap(),
            &HookRegistry::builtin(),
            &record,
            &[],
            &mut engine.budget,
            None,
        )
        .unwrap() else {
            panic!("the complete readable body must survive");
        };
        assert_eq!(module.tables[0].version, (0, 0));
        assert_eq!(module.tables[0].entries.len(), 1);
        assert_eq!(module.tables[0].null_entries.len(), 67);
        assert_eq!(module.tables[0].walk, "full");
        engine.note_publication_availability(
            "live interface discovery",
            &record,
            module.tables[0].version,
            header_available,
        );
        assert_eq!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.reason.contains("header metadata")
                    && skip.reason.contains("unreadable")),
            unavailable,
            "actual observed0.0 and unavailable metadata need distinct diagnostics"
        );
    }
}

#[test]
fn version_only_change_keeps_matching_words_but_pointer_changes_refuse() {
    let (view, maps, mut record) = self_export_fixture(ProcessViewId::for_test(0));
    record.version_major = 3;
    record.version_minor = 2;
    let mut changed_pointer = record;
    changed_pointer.pointers[0] += 1;
    assert!(matches!(
        lower_heap_publication_record(
            &view,
            &MapIndex::new(&maps).unwrap(),
            &HookRegistry::builtin(),
            &changed_pointer,
            &[],
            &mut CaptureWorkBudget::default(),
            None,
        )
        .unwrap(),
        HeapLowerOutcome::Refused(
            "a published table changed between the probe capture and validation"
        )
    ));
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let outcome = engine
        .process_export_record(
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(outcome.required_complete());
    assert_eq!(
        engine.publish.plan.slots.len(),
        1,
        "matching observed words survive metadata changes"
    );
    assert_eq!(engine.publish.modules[0].scanned.tables[0].version, (2, 40));
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("metadata changed")
                && skip.reason.contains("3.2")
                && skip.reason.contains("2.40")),
        "the metadata change remains explicit"
    );
}

#[test]
fn address_only_publication_has_no_captured_zero_version() {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    record.pid_tgid = u64::from(std::process::id()) << 32;
    record.table_ptr = 0x7000;
    record.symbol_id = HookRegistry::builtin().id("C_GetInterfaceList").unwrap();
    record.name_class = DISCOVERY_NAME_OTHER;
    record.announced_count = 1;
    assert!(valid_discovery_record(&record));
    assert_eq!(
        record_prefix_version(&record),
        None,
        "address-only transport does not assert observed version0.0"
    );
    record.version_major = 3;
    record.version_minor = 2;
    assert_eq!(
        record_prefix_version(&record),
        Some((3, 2)),
        "actual carried version metadata remains available"
    );
}

#[test]
fn opaque_publication_retains_observation_without_standard_names_or_list_position() {
    const TEST: &str = "discovery::engine::tests::opaque_publication_retains_observation_without_standard_names_or_list_position";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-opaque-pub") {
        return;
    }
    use crate::discovery::scan::{table_name_authorized, table_observation_authorized};

    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let address = fixture.write_table(0x2802, 68);
    let mut record = compatibility_publication_record(address, 0x2802, 68);
    let legacy = compatibility_lower_self(&record);
    let view = ProcessView::open(legacy.view, std::process::id()).unwrap();
    for kind in [
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
        DISCOVERY_KIND_INTERFACE_RETURN,
    ] {
        for class in [
            DISCOVERY_NAME_OTHER,
            DISCOVERY_NAME_NULL,
            DISCOVERY_NAME_UNREADABLE,
        ] {
            record.kind = kind;
            record.name_class = class;
            record.interface_index = 3;
            let module = publication_module(
                &view,
                &record,
                "C_GetInterface",
                legacy.key,
                legacy.path.clone(),
                legacy.tables[0].clone(),
            );
            let table = &module.tables[0];
            let score = table_evidence_score(
                0,
                &module.tables,
                &module.interfaces,
                &[],
                &[],
                &ObjectExports::NONE,
            );
            assert!(
                table.live_return,
                "the observed return is an acquisition fact"
            );
            assert!(table_observation_authorized(table, &score));
            assert!(
                !table_name_authorized(&score),
                "an opaque ABI does not prove standard names"
            );
            assert_eq!(module.interfaces[0].table, Some(0));
            assert_eq!(
                module.interfaces[0].index,
                if kind == DISCOVERY_KIND_INTERFACE_RETURN {
                    0
                } else {
                    3
                },
                "a selection request class is not an enumeration position"
            );
        }
    }
}

#[test]
fn mixed_legacy_and_opaque_publications_preserve_the_stronger_name_proof() {
    const TEST: &str = "discovery::engine::tests::mixed_legacy_and_opaque_publications_preserve_the_stronger_name_proof";
    if !crate::test_support::isolation::enter(TEST, "legacy-prefix-mixed-pub") {
        return;
    }
    use crate::discovery::scan::{table_name_authorized, table_observation_authorized};

    let fixture = LegacyPrefixBoundaryFixture::new();
    fixture.protect_tail();
    let address = fixture.write_table(0x2802, 68);
    let mut record = compatibility_publication_record(address, 0x2802, 68);
    let legacy = compatibility_lower_self(&record);
    let view = ProcessView::open(legacy.view, std::process::id()).unwrap();
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.name_class = DISCOVERY_NAME_OTHER;
    let opaque = publication_module(
        &view,
        &record,
        "C_GetInterface",
        legacy.key,
        legacy.path.clone(),
        legacy.tables[0].clone(),
    );
    for (first, second) in [
        (legacy.clone(), opaque.clone()),
        (opaque.clone(), legacy.clone()),
    ] {
        let mut merged = vec![first];
        merge_scanned_module(&mut merged, second);
        let module = &merged[0];
        let scores: Vec<_> = (0..module.tables.len())
            .map(|index| {
                table_evidence_score(
                    index,
                    &module.tables,
                    &module.interfaces,
                    &[],
                    &[],
                    &ObjectExports::NONE,
                )
            })
            .collect();
        assert!(
            scores.iter().any(table_name_authorized),
            "the typed getter proof survives either order"
        );
        assert_eq!(
            module.tables.len(),
            1,
            "one physical table has one row for identical contents"
        );
        assert!(table_observation_authorized(&module.tables[0], &scores[0]));
        assert!(
            module
                .interfaces
                .iter()
                .any(|interface| interface.name_class == "other" && interface.table.is_none()),
            "opaque metadata is retained without revoking an independent typed proof"
        );
    }
}

#[test]
fn acquired_ia32_sparse_table_uses_the_real_process_abi() {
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
    let program = dir.path().join("ia32-provider");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/provider-compatibility-ia32.c");
    assert!(
        Command::new("cc")
            .args(["-m32", "-fno-pie", "-no-pie", "-rdynamic"])
            .arg(&source)
            .arg("-o")
            .arg(&program)
            .status()
            .unwrap()
            .success(),
        "the required IA32 fixture must compile, never pass through a skip"
    );
    let mut child = ChildGuard(
        Command::new(&program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let values: Vec<_> = line
        .split_whitespace()
        .map(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap())
        .collect();
    assert_eq!(values.len(), 2);
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = HookRegistry::builtin().id("C_GetFunctionList").unwrap();
    record.pid_tgid = u64::from(child.0.id()) << 32;
    record.table_ptr = values[0];
    record.version_major = 2;
    record.version_minor = 40;
    record.pointers_attempted = 68;
    record.completed_prefix = 68;
    record.usable_n = 68;
    record.pointers[67] = values[1];
    assert!(valid_discovery_record(&record));
    let view = ProcessView::open(ProcessViewId::for_test(4304), child.0.id()).unwrap();
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", child.0.id())).unwrap()).unwrap();
    let result = lower_heap_publication_record(
        &view,
        &MapIndex::new(&maps).unwrap(),
        &HookRegistry::builtin(),
        &record,
        &[],
        &mut CaptureWorkBudget::default(),
        None,
    )
    .unwrap();
    let HeapLowerOutcome::Admitted(module, _) = result else {
        panic!("the actual IA32 table must lower");
    };
    assert_eq!(module.tables[0].entries.len(), 1);
    assert_eq!(module.tables[0].entries[0].name, "C_WaitForSlotEvent");
    assert_eq!(module.tables[0].null_entries.len(), 67);
}
