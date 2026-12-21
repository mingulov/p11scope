//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/instance.rs

use super::raise_fault_cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

/// A lost swap means another raiser already moved the cell past the
/// value read, which is all a raise needs: no retry storm can latch
/// coverage, and the exhaustion checks still hold.
#[test]
fn a_raise_reports_whether_it_moved_the_cell_itself() {
    assert_eq!(
        super::raise_fault_with_won(41, |seen, next| {
            assert_eq!((seen, next), (41, 42));
            Ok(seen)
        })
        .unwrap(),
        (42, true),
        "a won swap moved the cell"
    );
    assert_eq!(
        super::raise_fault_with_won(41, |_, _| Err(43)).unwrap(),
        (43, false),
        "a swap lost to another raiser did not"
    );
}

#[test]
fn a_raise_lost_to_other_raisers_still_succeeds() {
    let mut cell = 41u64;
    let raised = super::raise_fault_with(41, |seen, _| {
        // Another raiser wins every swap.
        cell = cell.max(seen) + 1;
        Err(cell)
    });
    assert_eq!(raised.unwrap(), 42);
    let exhausted =
        super::raise_fault_with(u64::from(u32::MAX) - 1, |_, _| Err(u64::from(u32::MAX) + 1));
    assert!(
        exhausted.is_err(),
        "a lost swap to exhaustion still refuses"
    );
}

#[test]
fn healthy_fault_raise_updates_the_real_atomic_cell() {
    let cell = AtomicU64::new(41);
    assert_eq!(raise_fault_cell(&cell).unwrap(), 42);
    assert_eq!(cell.load(Ordering::SeqCst), 42);
}

#[test]
fn last_representable_fault_raise_then_sentinel_refuses() {
    let cell = AtomicU64::new(u64::from(u32::MAX) - 1);
    assert_eq!(raise_fault_cell(&cell).unwrap(), u64::from(u32::MAX));
    assert!(raise_fault_cell(&cell).is_err());
    assert_eq!(cell.load(Ordering::SeqCst), u64::from(u32::MAX) + 1);
    assert!(raise_fault_cell(&cell).is_err());
    assert_eq!(cell.load(Ordering::SeqCst), u64::from(u32::MAX) + 1);
}

#[test]
fn fault_raise_never_moves_an_unrepresentable_cell() {
    let cell = AtomicU64::new(u64::from(u32::MAX) + 1);
    assert!(raise_fault_cell(&cell).is_err());
    assert_eq!(cell.load(Ordering::SeqCst), u64::from(u32::MAX) + 1);
}

#[test]
fn fault_raise_u64_max_returns_an_error_without_panic_or_wrap() {
    let cell = AtomicU64::new(u64::MAX);
    let result = std::panic::catch_unwind(|| raise_fault_cell(&cell));
    assert!(
        matches!(result, Ok(Err(_))),
        "exhaustion must return an ordinary refusal"
    );
    assert_eq!(cell.load(Ordering::SeqCst), u64::MAX);
}

#[test]
fn competing_fault_writers_never_reopen_an_exhausted_era() {
    // A raise lost to another raiser succeeds with the value the winner
    // installed (see `a_raise_lost_to_other_raisers_still_succeeds`), so
    // one to three writers report the last generation depending on the
    // interleaving; exactly one of them moved the cell itself.
    let cell = Arc::new(AtomicU64::new(u64::from(u32::MAX) - 1));
    let barrier = Arc::new(Barrier::new(4));
    let writers: Vec<_> = (0..3)
        .map(|_| {
            let cell = Arc::clone(&cell);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                super::raise_fault_cell_won(&cell)
            })
        })
        .collect();
    barrier.wait();
    let results: Vec<_> = writers
        .into_iter()
        .map(|writer| writer.join().unwrap())
        .collect();
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Ok((_, true))))
            .count(),
        1,
        "exactly one writer moves MAX-1 to MAX"
    );
    assert!(
        results
            .iter()
            .filter_map(|result| result.as_ref().ok())
            .all(|(raised, _)| *raised == u64::from(u32::MAX)),
        "every reported raise is the last representable generation"
    );
    let settled = cell.load(Ordering::SeqCst);
    assert!(
        settled == u64::from(u32::MAX) || settled == u64::from(u32::MAX) + 1,
        "the cell holds MAX or the refusal sentinel, never a reopened era"
    );
    assert!(raise_fault_cell(&cell).is_err());
    assert_eq!(cell.load(Ordering::SeqCst), u64::from(u32::MAX) + 1);
}
