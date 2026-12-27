//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/activation/tests.rs
//! INFO evidence group read: deadline gating, index order, no partial group.

use super::*;

/// Keymeta Task 7 stop window (spec §17.4): the evidence group
/// read gates each of its six cell lookups on the quantum
/// deadline — a clock already past the window yields before the
/// first cell, and a deadline crossed inside the first cell starts
/// no further cell. A failed cell ends the group with its cause
/// and starts no later cell; a healthy group reads all six cells
/// in index order.
#[test]
fn evidence_group_read_gates_each_cell_on_the_quantum_deadline() {
    use p11scope_ebpf_common::{
        INFO_EVIDENCE_ABANDONED_CALLS, INFO_EVIDENCE_INSERT_FAILURES,
        INFO_EVIDENCE_NESTED_OVERWRITES, INFO_EVIDENCE_RING_LOSS, INFO_EVIDENCE_STASH_MISMATCHES,
        INFO_EVIDENCE_UNMATCHED_RETURNS,
    };
    use std::cell::RefCell;
    let order = [
        INFO_EVIDENCE_INSERT_FAILURES,
        INFO_EVIDENCE_UNMATCHED_RETURNS,
        INFO_EVIDENCE_NESTED_OVERWRITES,
        INFO_EVIDENCE_STASH_MISMATCHES,
        INFO_EVIDENCE_RING_LOSS,
        INFO_EVIDENCE_ABANDONED_CALLS,
    ];
    // An already-expired window yields with zero cell starts.
    let starts = RefCell::new(Vec::new());
    let mut now = || Instant::now() + Duration::from_secs(60);
    let expired = Instant::now();
    assert!(
        matches!(
            read_evidence_cells(expired, &mut now, |index| {
                starts.borrow_mut().push(index);
                Ok(vec![1])
            }),
            InfoEvidenceRead::Yielded
        ),
        "an expired window yields before the first cell"
    );
    assert!(
        starts.borrow().is_empty(),
        "no cell starts at or past the deadline: {:?}",
        starts.borrow()
    );
    // A deadline crossed inside the first cell starts no further
    // cell: the clock reads inside the window once, then past it.
    let starts = RefCell::new(Vec::new());
    let reads = std::cell::Cell::new(0u32);
    let start = Instant::now();
    let deadline = start + Duration::from_secs(60);
    let mut now = || {
        reads.set(reads.get() + 1);
        if reads.get() == 1 { start } else { deadline }
    };
    assert!(
        matches!(
            read_evidence_cells(deadline, &mut now, |index| {
                starts.borrow_mut().push(index);
                Ok(vec![7])
            }),
            InfoEvidenceRead::Yielded
        ),
        "the mid-group crossing yields with no partial sample"
    );
    assert_eq!(
        *starts.borrow(),
        [INFO_EVIDENCE_INSERT_FAILURES],
        "only the first cell starts: {:?}",
        starts.borrow()
    );
    // A healthy group reads all six cells in index order.
    let starts = RefCell::new(Vec::new());
    let mut now = || start;
    let read = read_evidence_cells(deadline, &mut now, |index| {
        starts.borrow_mut().push(index);
        Ok(vec![u64::from(index), 1])
    });
    let InfoEvidenceRead::Done(Ok(cells)) = read else {
        panic!("a healthy group reads all six cells");
    };
    assert_eq!(
        *starts.borrow(),
        order,
        "cells read in index order: {:?}",
        starts.borrow()
    );
    assert_eq!(cells, [1, 2, 3, 4, 5, 6]);
    // A failed cell ends the group with its cause: later cells
    // never start.
    let starts = RefCell::new(Vec::new());
    let mut now = || start;
    let read = read_evidence_cells(deadline, &mut now, |index| {
        starts.borrow_mut().push(index);
        if index == INFO_EVIDENCE_UNMATCHED_RETURNS {
            return Err("cells broke".to_string());
        }
        Ok(vec![0])
    });
    let InfoEvidenceRead::Done(Err(error)) = read else {
        panic!("a failed cell ends the group with its cause");
    };
    assert_eq!(error, "cells broke");
    assert_eq!(
        *starts.borrow(),
        [
            INFO_EVIDENCE_INSERT_FAILURES,
            INFO_EVIDENCE_UNMATCHED_RETURNS
        ],
        "no cell starts past the failure: {:?}",
        starts.borrow()
    );
}

/// A cell whose processors add up to more than the type holds reads as the
/// largest number, not as the small one a wrapped sum would give.
#[test]
fn evidence_cell_sum_stops_at_the_maximum() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(60);
    let read = read_evidence_cells(deadline, &mut || now, |_| Ok(vec![u64::MAX, 2]));
    let InfoEvidenceRead::Done(Ok(cells)) = read else {
        panic!("a healthy group reads all six cells");
    };
    assert_eq!(cells, [u64::MAX; 6]);
}
