//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tables read from a provider file, compared with a scan of a process that
//! has it loaded.
use super::*;
use crate::test_support::half_loaded::{HalfLoadable, Symbols};

const VIEW: ProcessViewId = ProcessViewId(7);
const KEY: ObjectKey = ObjectKey {
    device: Device { major: 8, minor: 1 },
    inode: 4242,
};

fn search(path: &Path) -> Option<(FileTableSearch, File)> {
    let file = File::open(path).unwrap();
    let hooks = HookRegistry::builtin();
    let search = FileTableSearch::start(&file, KEY, path.to_str().unwrap(), &hooks, VIEW)?;
    Some((search, file))
}

/// The result, and how many passes with `window` bytes of data it took.
fn read_in_windows(path: &Path, window: usize) -> (FileTables, usize) {
    let (mut search, file) = search(path).unwrap();
    let passes = 1
        + (0..10_000)
            .take_while(|_| !search.pass_with(&file, window))
            .count();
    (search.finish(), passes)
}

fn read(path: &Path) -> FileTables {
    read_in_windows(path, WINDOW).0
}

/// What a scan finds in a process whose loader has finished.
fn scanned(files: &HalfLoadable) -> ScannedModule {
    let mut process = files.start();
    process.fill_half();
    process.fill_half();
    let hooks = HookRegistry::builtin();
    let view = ProcessView::open(ProcessViewId(0), process.pid()).unwrap();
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
    }
    table
}

#[test]
fn the_file_tells_the_same_table_as_a_process_that_loaded_it() {
    for files in [
        HalfLoadable::new(Symbols::None),
        HalfLoadable::with_a_shared_page(Symbols::None),
        HalfLoadable::with_the_list_last(Symbols::None),
        HalfLoadable::with_a_record_like_a_list(),
    ] {
        let living = scanned(&files);
        let FileTables { module, whole } = read(&files.provider);
        let module = module.unwrap();
        assert!(whole && module.tables_scan_finished);
        assert_eq!(module.tables.len(), 1);
        assert_eq!(module.tables[0].entries.len(), 68);
        let expected: Vec<_> = living.tables.iter().map(comparable).collect();
        assert_eq!(module.tables, expected);
        assert_eq!(module.exports, living.exports);
        assert_eq!(module.decoder_abi, living.decoder_abi);
    }
}

#[test]
fn a_table_with_a_symbol_is_left_to_a_living_process() {
    let files = HalfLoadable::new(Symbols::InTheList);
    let FileTables { module, whole } = read(&files.provider);
    assert!(module.is_none() && !whole);
}

/// The finished table is used at once. The other one, or the ones that the
/// provider makes for its interfaces, are still owed.
#[test]
fn a_table_beside_an_open_one_is_read() {
    for files in [
        HalfLoadable::new(Symbols::InASecondList),
        HalfLoadable::with_a_foreign_list(),
        HalfLoadable::with_interfaces_made_later(),
    ] {
        let FileTables { module, whole } = read(&files.provider);
        let module = module.unwrap();
        assert_eq!(module.tables.len(), 1);
        assert!(!whole && !module.tables_scan_finished);
    }
}

/// A file of any size is read to its end in small steps, and a table that lies
/// across the border of two steps is found once.
#[test]
fn a_file_is_searched_in_steps_of_any_size() {
    let files = HalfLoadable::with_the_list_last(Symbols::None);
    let whole = read(&files.provider).module.unwrap();
    for window in [1024, 1536, 4096] {
        let (tables, passes) = read_in_windows(&files.provider, window);
        assert!(tables.whole);
        assert_eq!(tables.module.unwrap(), whole, "window {window}");
        assert!(passes > 2, "{passes}");
    }
}

/// Words that no loader fills in are numbers, whatever they look like, and a
/// file that cannot be read as a loader does tells nothing.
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
    for relocations in [0u64, 1 << 30] {
        bytes[size + 8..size + 16].copy_from_slice(&relocations.to_le_bytes());
        std::fs::write(&files.provider, &bytes).unwrap();
        let FileTables { module, whole } = read(&files.provider);
        assert!(module.is_none() && !whole, "{relocations}");
    }
}

/// A program's own tables are left to its processes.
#[test]
fn a_program_is_not_searched() {
    assert!(search(&std::env::current_exe().unwrap()).is_none());
}

/// The file is never taken to be mapped where its own link-time numbers point.
#[test]
fn a_file_is_not_put_where_its_link_time_numbers_point() {
    let load = |vaddr| {
        let load = LoadSegment {
            vaddr,
            offset: 0x1000,
            filesz: 0x800,
            memsz: 0x3000,
            executable: false,
        };
        [(load, true)]
    };
    let place = |abi, vaddr| {
        let mappings = mappings_of(&load(vaddr), abi, KEY, "/p.so");
        mappings.map(|mappings| mappings[0].0.start)
    };
    for (abi, first) in PLACES {
        let put = place(abi, first + 0x2000).unwrap();
        assert!(put.abs_diff(first) > 0x10_0000, "{put:#x}");
    }
    assert_eq!(place(ElfAbi::Lp64, 0x1000), Some(PLACES[0].1));
    assert_eq!(place(ElfAbi::Ilp32, 0x1000), Some(PLACES[2].1));
    // One that fits nowhere is not read this way.
    let mut huge = load(0x1000);
    huge[0].0.memsz = 0xf000_0000;
    assert!(mappings_of(&huge, ElfAbi::Ilp32, KEY, "/p.so").is_none());
}
