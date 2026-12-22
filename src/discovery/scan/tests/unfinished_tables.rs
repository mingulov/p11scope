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
    let view = ProcessView::open(ProcessViewId(0), process.pid()).unwrap();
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
