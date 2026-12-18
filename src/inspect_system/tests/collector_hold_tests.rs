//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Repeating the collector's advisory read must replace just its own demand.

use super::super::{CaptureWorkBudget, HandleTable, reserve_count_manifest_rows};
use crate::discovery::handle_table::pending::Handoff;

#[test]
fn returning_a_count_hold_does_not_accumulate_or_release_another_phase() {
    // The document has one object. No pin or provider path is opened by
    // the advisory count. Drive actual reads across the budget handoff.
    let (_dir, path) = super::count_manifest_doc();
    let mut budget = CaptureWorkBudget::default();
    let mut table = HandleTable::new(2);
    let mut seen = Vec::new();
    for demand in [1, 1, 1, 0, 3, 0] {
        reserve_count_manifest_rows(&mut table, &vec![path.clone(); demand], &budget);
        seen.push((
            table.scan_cap(),
            table.stats().len,
            budget.attempted_io_bytes(),
        ));
        let carried = Handoff::take(table, &mut budget).unwrap();
        (table, budget) = carried.install(|| true).unwrap();
    }
    assert_eq!(
        seen,
        [
            (1, 0, 0),
            (1, 0, 0),
            (1, 0, 0),
            (2, 0, 0),
            (0, 0, 0),
            (2, 0, 0)
        ]
    );

    table.reserve_rows(1);
    reserve_count_manifest_rows(&mut table, &[path.clone(), path], &budget);
    assert_eq!(table.scan_cap(), 0);
    reserve_count_manifest_rows(&mut table, &[], &budget);
    assert_eq!(table.scan_cap(), 1);
    table.release_rows(1);
    assert_eq!(table.scan_cap(), 2);
}
