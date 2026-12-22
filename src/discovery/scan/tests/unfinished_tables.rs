//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A scan that comes between the mapping of a provider and the loader's
//! work on it.
use super::super::*;
use crate::test_support::half_loaded::HalfLoadable;

/// The scans of one provider: unfilled, half filled and filled in. Each gives
/// the module and how often its unfinished tables are named.
fn scans_along_the_load(symbolic: bool) -> Vec<(ScannedModule, usize)> {
    let files = HalfLoadable::new(symbolic);
    let mut process = files.start();
    let hooks = HookRegistry::builtin();
    let mut scans = Vec::new();
    for half in 0..3 {
        if half > 0 {
            process.fill_half();
        }
        let view = ProcessView::open(ProcessViewId(0), process.pid()).unwrap();
        let request = ScanRequest {
            pid: process.pid(),
            hints: std::slice::from_ref(&files.provider),
            hooks: &hooks,
        };
        let mut budget = CaptureWorkBudget::default();
        let outcome = scan_process_view(&request, &view, &mut budget).unwrap();
        let named = (outcome.skipped().iter())
            .filter(|skip| skip.reason == unfinished_tables_reason())
            .count();
        scans.push((outcome.modules()[0].clone(), named));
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
    let scans = scans_along_the_load(false);
    for (module, named) in &scans {
        assert_whole_table(module);
        assert_eq!(module.tables[0].entries, scans[2].0.tables[0].entries);
        assert_eq!(*named, 0);
    }
}

#[test]
fn a_table_with_a_symbol_counts_only_once_the_loader_has_resolved_it() {
    let scans = scans_along_the_load(true);
    for (module, named) in &scans[..2] {
        assert!(module.tables.is_empty(), "{:?}", module.tables);
        assert!(!module.tables_scan_finished);
        assert!(!module.exports.is_empty(), "a rescan is owed");
        assert_eq!(*named, 1);
    }
    assert_whole_table(&scans[2].0);
    assert_eq!(scans[2].1, 0);
}
