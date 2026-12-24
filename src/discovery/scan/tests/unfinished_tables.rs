//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A scan that comes between the mapping of a provider and the loader's
//! work on it.
use super::super::*;
use crate::test_support::half_loaded::{HalfLoadable, HalfLoaded, Symbols};

/// One scan of `process`: the provider, and whether its unfinished tables are
/// named.
fn scan(
    files: &HalfLoadable,
    process: &HalfLoaded,
    budget: &mut CaptureWorkBudget,
) -> (ScannedModule, bool) {
    let hooks = HookRegistry::builtin();
    let view = ProcessView::open(ProcessViewId::for_test(0), process.pid()).unwrap();
    let request = ScanRequest {
        pid: process.pid(),
        hints: std::slice::from_ref(&files.provider),
        hooks: &hooks,
    };
    let outcome = scan_process_view(&request, &view, budget).unwrap();
    let named = (outcome.skipped().iter())
        .filter(|skip| skip.reason == unfinished_tables_reason())
        .count();
    assert!(named <= 1);
    (outcome.modules()[0].clone(), named == 1)
}

/// The scans of one process: unfilled, half filled and filled in.
fn scans_along_the_load(symbols: Symbols) -> Vec<(ScannedModule, bool)> {
    let files = HalfLoadable::new(symbols);
    let mut process = files.start();
    let mut budget = CaptureWorkBudget::default();
    let mut scans = vec![scan(&files, &process, &mut budget)];
    for _ in 0..2 {
        process.fill_half();
        scans.push(scan(&files, &process, &mut budget));
    }
    scans
}

fn assert_whole_table(module: &ScannedModule) {
    assert_eq!(module.tables.len(), 1);
    let table = &module.tables[0];
    assert_eq!(table.entries.len(), 68);
    // The code at the link-time numbers is another file's: none points there.
    assert!(table.entries.iter().all(|entry| entry.object == module.key));
}

#[test]
fn a_table_is_known_before_the_loader_has_filled_it_in() {
    let scans = scans_along_the_load(Symbols::None);
    for (module, named) in &scans {
        assert_whole_table(module);
        assert_eq!(module.tables[0].entries, scans[2].0.tables[0].entries);
        assert!(!named);
    }
}

#[test]
fn a_table_with_a_symbol_counts_only_once_the_loader_has_resolved_it() {
    let scans = scans_along_the_load(Symbols::InTheList);
    for (module, named) in &scans[..2] {
        assert!(module.tables.is_empty(), "{:?}", module.tables);
        assert!(!module.tables_scan_finished);
        assert!(!module.exports.is_empty(), "a rescan is owed");
        assert!(named);
    }
    assert_whole_table(&scans[2].0);
    assert!(!scans[2].1);
}

#[test]
fn an_open_table_does_not_hold_back_a_finished_one() {
    let scans = scans_along_the_load(Symbols::InASecondList);
    for (module, named) in &scans[..2] {
        assert_whole_table(module);
        assert_eq!(module.tables[0], scans[2].0.tables[0]);
        assert!(named, "the second list is still named");
        assert!(!module.tables_scan_finished);
    }
    assert_eq!((scans[2].0.tables.len(), scans[2].1), (2, false));
}

#[test]
fn what_one_process_left_unfinished_says_nothing_about_the_next() {
    let files = HalfLoadable::new(Symbols::InTheList);
    // A file that changed a moment ago is not remembered at all.
    std::thread::sleep(std::time::Duration::from_millis(3_100));
    let mut budget = CaptureWorkBudget::default();
    for _ in 0..2 {
        let unfinished = files.start();
        assert!(scan(&files, &unfinished, &mut budget).1);
    }
    let mut finished = files.start();
    finished.fill_half();
    finished.fill_half();
    let (module, named) = scan(&files, &finished, &mut budget);
    assert_whole_table(&module);
    assert!(!named);
    // And the other way round.
    let (module, named) = scan(&files, &files.start(), &mut budget);
    assert!(module.tables.is_empty());
    assert!(named);
}

#[test]
fn a_list_in_a_page_of_two_mappings_is_found_once_and_right() {
    for symbols in [Symbols::None, Symbols::InTheList] {
        let files = HalfLoadable::with_a_shared_page(symbols);
        let mut process = files.start();
        process.fill_half();
        process.fill_half();
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.pid())).unwrap();
        let offsets: Vec<_> = (maps.lines())
            .filter(|line| line.ends_with("libprov.so"))
            .map(|line| line.split_whitespace().nth(2).unwrap().to_string())
            .collect();
        assert!(
            (1..offsets.len()).any(|at| offsets[at] == offsets[at - 1]),
            "two mappings show one page: {offsets:?}"
        );
        let mut budget = CaptureWorkBudget::default();
        let (module, named) = scan(&files, &process, &mut budget);
        assert_whole_table(&module);
        let starts = function_offsets(&files.provider);
        for entry in &module.tables[0].entries {
            assert!(starts.contains(&entry.file_offset), "{entry:?}");
        }
        assert!(!named, "the dead copy is not unfinished work");
        assert!(module.tables_scan_finished);
    }
}

/// Where the file's functions start.
fn function_offsets(path: &std::path::Path) -> BTreeSet<u64> {
    use object::{Object as _, ObjectSegment as _, ObjectSymbol as _};
    let bytes = std::fs::read(path).unwrap();
    let file = object::File::parse(&*bytes).unwrap();
    (file.symbols())
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text && symbol.is_definition())
        .filter_map(|symbol| {
            (file.segments())
                .find(|segment| {
                    (segment.address()..segment.address() + segment.size())
                        .contains(&symbol.address())
                })
                .map(|segment| segment.file_range().0 + symbol.address() - segment.address())
        })
        .collect()
}

/// A scan reads for a while, and the loader may overtake it: the words it
/// writes last can then look finished beside a table that is not.
#[test]
fn finished_words_elsewhere_say_nothing_about_a_table() {
    for symbols in [Symbols::None, Symbols::InTheList] {
        let files = HalfLoadable::with_the_list_last(symbols);
        let mut process = files.start();
        let mut budget = CaptureWorkBudget::default();
        for _ in 0..2 {
            process.fill_half();
            let (module, _) = scan(&files, &process, &mut budget);
            for entry in module.tables.iter().flat_map(|table| &table.entries) {
                assert_eq!(entry.object, module.key, "a number of another file");
            }
        }
        assert_whole_table(&scan(&files, &process, &mut budget).0);
    }
}

/// Looking again changes nothing about such a file, so the scan ends with one
/// row, and an empty capture does not call it a file without a table.
#[test]
fn a_file_with_too_many_relocations_is_refused_once_and_for_all() {
    let files = HalfLoadable::with_a_huge_relocation_table();
    let process = files.start();
    let hooks = HookRegistry::builtin();
    let view = ProcessView::open(ProcessViewId::for_test(0), process.pid()).unwrap();
    let request = ScanRequest {
        pid: process.pid(),
        hints: std::slice::from_ref(&files.provider),
        hooks: &hooks,
    };
    let rows = |budget: &mut CaptureWorkBudget| {
        let outcome = scan_process_view(&request, &view, budget).unwrap();
        assert!(outcome.modules()[0].tables.is_empty());
        assert!(outcome.modules()[0].interfaces.is_empty());
        (outcome.skipped().iter())
            .filter(|skip| names_unknown_tables(&skip.reason))
            .map(|skip| skip.reason.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rows(&mut CaptureWorkBudget::default()),
        [refused_tables_reason()]
    );
    let mut held = CaptureWorkBudget::default();
    held.set_scan_view_held(true);
    assert_eq!(rows(&mut held), [refused_tables_reason()]);
    // A capture that looks again repeats the verdict on every pass.
    let mut facts = RetainedFileFacts::default();
    let passes = [0; 4].map(|_| {
        let kept = std::mem::take(&mut facts);
        let mut budget = CaptureWorkBudget::default().with_retained_file_facts(kept);
        let rows = rows(&mut budget);
        facts = budget.take_retained_file_facts();
        (rows, facts.cursor_counts().unfinished)
    });
    for (number, pass) in passes.into_iter().enumerate() {
        let open = usize::from(number == 0);
        assert_eq!(pass, (vec![refused_tables_reason()], open));
    }
}
