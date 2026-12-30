//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Tables read from a provider file, compared with a scan of a process that
//! has it loaded.
use super::*;
use crate::discovery::scan::{ScanRequest, scan_process_view};
use crate::process::ProcessView;
use crate::test_support::half_loaded::{HalfLoadable, Symbols};
use scopekit_elf::ElfAbi;
use scopekit_procfs::maps::Device;
use std::path::Path;

const VIEW: ProcessViewId = ProcessViewId::for_test(7);
const KEY: ObjectKey = ObjectKey {
    device: Device { major: 8, minor: 1 },
    inode: 4242,
};

fn search(path: &Path) -> Option<(FileTableSearch, File)> {
    let file = File::open(path).unwrap();
    let hooks = HookRegistry::builtin();
    let search = FileTableSearch::start(&file, KEY, path.to_str().unwrap(), &hooks, VIEW).ok()?;
    Some((search, file))
}

/// The result, and how many steps of `size` bytes it took.
fn read_in_steps(path: &Path, size: usize) -> (Option<ScannedModule>, usize) {
    let Some((mut search, file)) = search(path) else {
        return (None, 0);
    };
    let steps = (0..100_000)
        .take_while(|_| !search.step(&file, size))
        .count();
    (search.finish().0, steps)
}

fn read(path: &Path) -> Option<ScannedModule> {
    read_in_steps(path, STEP).0
}

/// What a scan finds in a process whose loader has finished.
fn scanned(files: &HalfLoadable) -> ScannedModule {
    let mut process = files.start();
    process.fill_half();
    process.fill_half();
    let hooks = HookRegistry::builtin();
    let view = ProcessView::open(ProcessViewId::for_test(0), process.pid()).unwrap();
    let request = ScanRequest {
        pid: process.pid(),
        hints: std::slice::from_ref(&files.provider),
        hooks: &hooks,
    };
    let outcome = scan_process_view(&request, &view, &mut CaptureWorkBudget::default()).unwrap();
    outcome.modules()[0].clone()
}

/// A table without what only a process or the learned file's key tells.
fn comparable(table: &ScannedTable) -> ScannedTable {
    let mut table = table.clone();
    table.address = 0;
    for entry in &mut table.entries {
        entry.object = KEY;
        entry.object_path = String::new();
    }
    table
}

#[test]
fn the_file_tells_the_same_tables_as_a_process_that_loaded_it() {
    for (files, tables) in [
        (HalfLoadable::new(Symbols::None), 1),
        // The getter in the list is a symbol of the file itself.
        (HalfLoadable::new(Symbols::InTheList), 1),
        (HalfLoadable::new(Symbols::InASecondList), 2),
        (HalfLoadable::with_a_shared_page(Symbols::None), 1),
        (HalfLoadable::with_the_list_last(Symbols::None), 1),
    ] {
        let living = scanned(&files);
        let module = read(&files.provider).unwrap();
        assert_eq!(module.tables.len(), tables);
        // Without the mark a module that yields no table is never named.
        assert!(living.table_decode_attempted && module.table_decode_attempted);
        assert!(module.tables.iter().all(|table| table.entries.len() == 68));
        let paths = module.tables.iter().flat_map(|table| &table.entries);
        assert!(
            paths
                .into_iter()
                .all(|entry| entry.object_path == module.path)
        );
        let expected: Vec<_> = living.tables.iter().map(comparable).collect();
        let told: Vec<_> = module.tables.iter().map(comparable).collect();
        assert_eq!(told, expected);
        assert_eq!(module.exports, living.exports);
        assert_eq!(module.decoder_abi, living.decoder_abi);
        // A process has the last word.
        assert!(!module.tables_scan_finished);
    }
}

/// Compact relocations, and a library for 32-bit programs, whose addends stand
/// in the words themselves.
#[test]
fn every_kind_of_library_is_read() {
    let usual = read(&HalfLoadable::new(Symbols::None).provider).unwrap();
    let names = |module: &ScannedModule| -> Vec<_> {
        let entries = module.tables[0].entries.iter();
        entries.map(|entry| entry.name).collect()
    };
    for (files, abi) in [
        (HalfLoadable::with_compact_relocations(), ElfAbi::Lp64),
        (HalfLoadable::for_32_bits(), ElfAbi::Ilp32),
    ] {
        let module = read(&files.provider).unwrap();
        assert_eq!(module.decoder_abi, Some(abi));
        assert_eq!(module.tables.len(), 1);
        assert_eq!(module.tables[0].version, (2, 40));
        assert_eq!(names(&module), names(&usual));
        let getter = module.tables[0].entries.iter();
        let getter = getter
            .clone()
            .find(|entry| entry.name == "C_GetFunctionList");
        let (_, exported) = search(&files.provider).unwrap().0.facts.exports[0].clone();
        assert_eq!(getter.unwrap().file_offset, exported);
    }
}

/// The file names the function of another library but not its place, so the
/// table keeps its other 67 and says which one is missing. In a process that
/// one is known too.
#[test]
fn a_table_with_a_function_of_another_library_keeps_the_others() {
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN"]);
    let module = read(&files.provider).unwrap();
    assert_eq!(module.tables.len(), 1);
    let table = &module.tables[0];
    assert_eq!((table.entries.len(), table.version), (67, (2, 40)));
    let elsewhere: Vec<_> = table.unpinned.iter().map(|it| &*it.subject).collect();
    assert_eq!(elsewhere, ["C_Sign"]);
    let whole = read(&HalfLoadable::new(Symbols::None).provider).unwrap();
    let names =
        |table: &ScannedTable| -> Vec<_> { table.entries.iter().map(|entry| entry.name).collect() };
    let mut expected = names(&whole.tables[0]);
    expected.retain(|name| *name != "C_Sign");
    assert_eq!(names(table), expected);
    // A list of nothing but another library's functions has no place to
    // hook, but it is kept so the report names that library.
    let files = HalfLoadable::with_a_foreign_list();
    let module = read(&files.provider).unwrap();
    assert_eq!(module.tables.len(), 2);
    let foreign = module
        .tables
        .iter()
        .find(|table| table.entries.is_empty())
        .expect("the foreign list is kept");
    assert!(!foreign.unpinned.is_empty());
    assert!(
        foreign
            .unpinned
            .iter()
            .all(|missing| { crate::discovery::scan::is_another_library_reason(&missing.reason) })
    );
}

/// Which function a getter of another library is only a process shows, and the
/// proof of the whole table can depend on it.
#[test]
fn a_table_with_a_getter_of_another_library_is_left_to_a_process() {
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_GETTER"]);
    let (mut search, file) = search(&files.provider).unwrap();
    while !search.step(&file, STEP) {}
    assert_eq!(search.finish(), (None, None));
}

/// What an interface names is a table of the provider, whatever else looks
/// like one.
#[test]
fn a_named_table_is_kept_among_too_many() {
    for (more, kept) in [
        (&["-DMANY_LISTS=6"][..], 0),
        (&["-DMANY_LISTS=6", "-DINTERFACE"], 1),
    ] {
        let files = HalfLoadable::linked_with_another(more);
        let (mut search, file) = search(&files.provider).unwrap();
        while !search.step(&file, STEP) {}
        let (module, end) = search.finish();
        assert_eq!(end, Some(EarlyEnd::MoreThanAProvider));
        let module = module.filter(|module| !module.tables.is_empty());
        assert_eq!(module.as_ref().map_or(0, |it| it.tables.len()), kept);
        if let Some(module) = module {
            assert_eq!(module.interfaces.len(), 1);
            assert_eq!(module.interfaces[0].table, Some(0));
        }
    }
}

/// The search began in a whole file. What it did not reach is unknown then,
/// whether the file is read on or read again after a rest.
#[test]
fn a_file_that_becomes_shorter_is_named() {
    for again in [false, true] {
        let files = HalfLoadable::new(Symbols::None);
        let (mut search, file) = search(&files.provider).unwrap();
        let writer = std::fs::File::options().write(true).open(&files.provider);
        writer.unwrap().set_len(100).unwrap();
        if again {
            search.data = None;
        }
        assert!(search.pass(
            &file,
            crate::clock::now() + std::time::Duration::from_secs(60)
        ));
        assert_eq!(search.finish(), (None, Some(EarlyEnd::CutShort)));
    }
}

/// Pointers to the data of another library, as Haskoki has them by the hundred,
/// make no table of the numbers before them.
#[test]
fn data_of_another_library_makes_no_table() {
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_DATA"]);
    let (mut search, file) = search(&files.provider).unwrap();
    while !search.step(&file, STEP) {}
    let (module, end) = search.finish();
    assert_eq!(end, None);
    let tables = module.unwrap().tables;
    let found: Vec<_> = tables
        .iter()
        .map(|it| (it.version, it.entries.len()))
        .collect();
    assert_eq!(found, [((2, 40), 68)]);
}

/// A file with more tables than any provider has is not used, and the search
/// ends early.
#[test]
fn a_file_full_of_tables_is_given_up() {
    let files = HalfLoadable::with_many_lists();
    let (module, steps) = read_in_steps(&files.provider, 2048);
    assert_eq!(module, None);
    let (mut search, file) = search(&files.provider).unwrap();
    while !search.step(&file, 2048) {}
    let found = search.module.tables.len();
    assert!((65..70).contains(&found), "{found} after {steps} steps");
    assert!(!search.for_interfaces);
    assert_eq!(search.finish(), (None, Some(EarlyEnd::MoreThanAProvider)));
}

/// Its relocations name more than any real file's.
#[test]
fn a_file_that_asks_for_too_much_work_is_not_searched() {
    let files = HalfLoadable::with_a_huge_relocation_table();
    let file = File::open(&files.provider).unwrap();
    let end = FileTableSearch::start(&file, KEY, "/p.so", &HookRegistry::builtin(), VIEW);
    assert_eq!(end.err(), Some(Some(EarlyEnd::MoreThanAProvider)));
}

/// A file that claims a terabyte and holds a few pages: the search ends, and
/// what stands in the file is found. One of real bytes is read to its end.
#[test]
fn the_search_grows_with_the_bytes_that_a_file_holds() {
    let files = HalfLoadable::with_a_hole(1 << 40);
    let (mut holes, file) = search(&files.provider).unwrap();
    let steps = (0..1000).take_while(|_| !holes.step(&file, STEP)).count();
    assert!((64..70).contains(&steps), "{steps}");
    let (module, end) = holes.finish();
    assert_eq!(end, Some(EarlyEnd::AllowanceSpent));
    assert_eq!(module.unwrap().tables.len(), 1);
    let (mut held, file) = search(&HalfLoadable::new(Symbols::None).provider).unwrap();
    while !held.step(&file, STEP) {}
    assert_eq!(held.finish().1, None);
}

/// A search that rested finds the same. It keeps the little that a usual file
/// needs.
#[test]
fn a_search_goes_on_after_a_rest() {
    for (files, kept) in [
        (HalfLoadable::with_the_list_last(Symbols::None), true),
        (HalfLoadable::with_many_pointers(), false),
    ] {
        let (mut search, file) = search(&files.provider).unwrap();
        while !search.step(&file, STEP) {
            search.rest();
            assert_eq!(search.data.is_some(), kept);
        }
        assert_eq!(search.finish(), (read(&files.provider), None));
    }
}

/// What is read again counts as work, so many rests do not add up to more.
#[test]
fn many_rests_do_not_make_more_work() {
    let files = HalfLoadable::with_many_pointers().stretched(1 << 40);
    let (mut search, file) = search(&files.provider).unwrap();
    let mut readings = 0;
    while !search.step(&file, STEP) {
        search.rest();
        readings += 1;
        assert!(readings < 10);
    }
    assert_eq!(search.finish().1, Some(EarlyEnd::AllowanceSpent));
}

/// A file of any size is read to its end in small steps, and a table that lies
/// across the border of two steps is found once.
#[test]
fn a_file_is_searched_in_steps_of_any_size() {
    let files = HalfLoadable::with_the_list_last(Symbols::None);
    let whole = read(&files.provider);
    assert!(whole.is_some());
    for size in [1024, 1536, 4096] {
        let (tables, steps) = read_in_steps(&files.provider, size);
        assert_eq!(tables, whole, "steps of {size}");
        assert!(steps > 2, "{steps}");
    }
}

/// Words that no loader fills in are numbers, whatever they look like.
#[test]
fn a_table_of_link_time_numbers_is_no_table() {
    let files = HalfLoadable::new(Symbols::None);
    let mut bytes = std::fs::read(&files.provider).unwrap();
    let word = |bytes: &[u8], at: usize| {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
    };
    let dynamic = (word(&bytes, 32)..)
        .step_by(56)
        .find(|at| bytes[*at] == 2)
        .map(|at| word(&bytes, at + 8))
        .unwrap();
    let size = (dynamic..)
        .step_by(16)
        .find(|at| word(&bytes, *at) == 8)
        .unwrap();
    assert!(read(&files.provider).is_some());
    bytes[size + 8..size + 16].fill(0);
    std::fs::write(&files.provider, &bytes).unwrap();
    assert_eq!(read(&files.provider), None);
}

/// A program's own tables are left to its processes.
#[test]
fn a_program_is_not_searched() {
    assert!(search(&std::env::current_exe().unwrap()).is_none());
}

/// Data that the loader leaves alone holds no addresses, also where its numbers
/// are the link-time addresses of functions.
#[test]
fn numbers_that_look_like_functions_are_no_table() {
    let files = HalfLoadable::with_numbers_like_functions();
    let (search, _) = search(&files.provider).unwrap();
    let code = place_of(&search.parts, HalfLoadable::NUMBER_IN_THE_CODE);
    assert!(code.is_some_and(|(_, code)| code));
    let tables = read(&files.provider).unwrap().tables;
    assert_eq!(tables.len(), 1);
    assert!(
        tables[0]
            .entries
            .iter()
            .all(|entry| Some(entry.file_offset) != code.map(|it| it.0))
    );
}
