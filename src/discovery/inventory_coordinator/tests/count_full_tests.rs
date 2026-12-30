//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Only so many counts may wait for one publication. The calls of a count
//! that cannot wait are named in a gap: once, and the row says that it is
//! complete only through the reading before them.
use super::count_script::{Step, Stop, report, wrong_orders};
use super::tests::NativeScene;
use super::*;

/// What was wrong in the orders, a few of them in words.
fn check((ran, wrong): (usize, Vec<String>), possible: usize) {
    let first: Vec<_> = wrong.iter().take(40).collect();
    assert!(
        wrong.is_empty(),
        "{} of {ran} orders: {first:#?}",
        wrong.len()
    );
    assert_eq!(ran, possible, "the orders that are possible");
}

/// The calls whose count finds no room to wait are not told again with the
/// next count, and those that wait already are not named.
#[test]
fn calls_without_room_to_wait_are_told_once() {
    use Step::*;
    let cases: [(&[&[Step]], u64); 11] = [
        // The provider is not admitted: the counts that wait get no row.
        (
            &[&[Mapped], &[Barred, RowOnly(3), Count(10), Full, Count(25)]],
            25,
        ),
        (
            &[
                &[Mapped],
                &[Barred, RowOnly(3), Count(10), Full, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (&[&[RowOnly(3), Full, Count(25)]], 25),
        (&[&[RowOnly(3), Full, Count(25)], &[Count(40)]], 40),
        (&[&[Mapped], &[RowOnly(3), Full, Count(25)]], 25),
        (
            &[&[Mapped], &[RowOnly(3), Full, Count(25)], &[Count(40)]],
            40,
        ),
        (&[&[Mapped], &[RowOnly(3), Count(10), Full, Count(25)]], 25),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Full, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Count(12), Full, Count(25), Count(30)],
                &[Count(40)],
            ],
            40,
        ),
        // The waiting count is refused as well: the provider was not found.
        (
            &[&[RowOnly(3), Count(10), Full, Count(25)], &[Count(40)]],
            40,
        ),
        // The first count of the pair cannot wait.
        (
            &[&[Mapped], &[Full, RowOnly(3), Count(25)], &[Count(40)]],
            40,
        ),
    ];
    for (groups, kernel) in cases {
        for end in [None, Some(Stop::Published), Some(Stop::Waiting)] {
            let told = report(groups, end);
            assert_eq!(
                told.rows + told.gaps,
                kernel,
                "{groups:?}, {end:?}: {} in rows, {} in gaps",
                told.rows,
                told.gaps
            );
        }
    }
}

/// The place goes to a second provider while counts wait: the first of them is
/// in the row of the one and the later ones in the row of the other, which has
/// only the calls after it.
#[test]
fn calls_of_two_rows_are_told_once() {
    use Step::*;
    let cases: [(&[Step], u64); 2] = [
        (&[RowOnly(3), RowOnly(3), Swap, Count(9), Count(21)], 21),
        (
            &[RowOnly(3), RowOnly(3), Swap, Count(9), Count(21), Count(45)],
            45,
        ),
    ];
    for (group, kernel) in cases {
        let told = report(&[group], None);
        assert_eq!((told.rows, told.gaps), (kernel, 0), "{group:?}");
        assert_eq!(told.row, None, "{group:?}: two rows have calls");
    }
}

/// The row is complete through its last reading before the named calls, also
/// when a second count cannot wait or the counts before them are refused.
#[test]
fn a_row_without_room_for_later_calls_ends_at_its_last_reading() {
    use Step::*;
    let cases: [(&[&[Step]], u64); 10] = [
        // The same, and the row has earlier counts already.
        (
            &[
                &[OnlyB, RowOnly(3), Count(9)],
                &[Count(21), Both, Count(45)],
            ],
            21,
        ),
        // The provider is shared before the last waiting count is decided:
        // the row has the counts before that.
        (
            &[&[OnlyB, RowOnly(3), Count(9), Both, Count(21), Count(45)]],
            9,
        ),
        // The counts that wait at the end may still go to one of two rows.
        (
            &[
                &[OnlyB, RowOnly(3), RowOnly(3)],
                &[RowOnly(3), RowOnly(3), Count(9)],
            ],
            9,
        ),
        (&[&[Mapped], &[RowOnly(3), Count(10), Full, Count(25)]], 10),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Full, Count(25), Count(60)],
            ],
            10,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Full, Count(25)],
                &[Full, Count(60)],
            ],
            10,
        ),
        (
            &[&[Mapped], &[RowOnly(3), Full, Count(10)], &[Count(25)]],
            15,
        ),
        // The waiting count is refused as well.
        (
            &[&[Mapped], &[Row(3)], &[Shared, Count(10), Full, Count(25)]],
            3,
        ),
        // The process has ended before its first count is decided.
        (
            &[&[Mapped], &[RowOnly(3), Gone, Count(9), Full, Count(21)]],
            9,
        ),
        // The kernel's row comes again after the refusal.
        (
            &[
                &[Mapped],
                &[Row(3)],
                &[Shared, Count(10), Full, Count(25)],
                &[RowOnly(25)],
            ],
            3,
        ),
    ];
    for (groups, in_row) in cases {
        for end in [Stop::Published, Stop::Waiting] {
            let told = report(groups, Some(end));
            assert_eq!(
                told.row.map(|(count, _)| count),
                Some(in_row),
                "{groups:?}, {end:?}"
            );
            assert!(
                told.until_is_right(),
                "{groups:?}, {end:?}: {:?} of {:?}",
                told.row,
                told.readings
            );
        }
    }
}

/// Every order of up to five steps, with one of them that leaves no room.
#[test]
fn every_short_order_without_room_tells_each_call_once() {
    let steps = ['R', 'C', 'M', 'S', 'B', 'A', 'W', 'E', 'F'];
    check(wrong_orders(&steps, 2..=5, None), 3386);
}

/// In every order the row names the instant through which it is complete,
/// whether the counting ends before or after the last publication.
#[test]
fn every_short_order_says_until_when_the_row_is_complete() {
    let steps = ['R', 'r', 'C', 'M', 'S', 'B', 'A', 'W', 'F'];
    for end in [Stop::Published, Stop::Waiting] {
        check(wrong_orders(&steps, 2..=5, Some(end)), 4078);
    }
}

/// The calls that are in the row of the first provider already are not in the
/// gap of a later count of the second one, which is not admitted yet.
#[test]
fn calls_in_a_row_are_not_named_when_the_place_moves_on() {
    use Step::*;
    let last = [
        RowOnly(9),
        Look,
        SwapUnresolved,
        RowOnly(21),
        Look,
        Full,
        Count(45),
    ];
    let told = report(&[&[Mapped], &last], None);
    assert_eq!((told.rows, told.gaps), (9, 36));
    let told = report(&[&[Mapped], &last, &[Count(95)]], None);
    assert_eq!((told.rows, told.gaps), (9, 86));
}

/// A provider with two files has one row. A second provider comes to the
/// place of the first file, and the calls after that are refused: the row is
/// complete only through the reading before them, though the second file goes
/// on.
#[test]
fn a_row_of_two_files_ends_before_the_refused_calls_of_one() {
    use Step::*;
    for end in [Stop::Published, Stop::Waiting] {
        let told = report(
            &[
                &[TwoFiles, Mapped],
                &[RowOnly(3), Look],
                &[Row2(5), Look],
                &[Shared],
                &[Count(9), Count2(15), Look],
            ],
            Some(end),
        );
        assert_eq!(told.gaps, 6, "{end:?}: the later calls of the first file");
        let (_, until) = told.row.expect("one row");
        let (named, _) = told.readings[1];
        assert!(
            until.is_some_and(|until| until < named),
            "{end:?}: {told:?}"
        );
    }
}

/// A process is seen again with two files, and only one of them has new
/// calls. No gap has any calls, so the row is complete through the last
/// reading.
#[test]
fn a_pair_seen_again_without_new_calls_does_not_end_the_row() {
    use Step::*;
    for end in [Stop::Published, Stop::Waiting] {
        for last in [&[Again(5), Row2(2), Look][..], &[Again(1), Row2(6), Look]] {
            let told = report(
                &[
                    &[TwoFiles, Mapped],
                    &[RowOnly(1), Look],
                    &[Row2(2), Look],
                    &[Gone],
                    &[FoldLate],
                    last,
                ],
                Some(end),
            );
            assert_eq!(told.gaps, 0, "{last:?}, {end:?}");
            let (_, until) = told.row.expect("one row");
            let readings = told.readings.iter().chain(&told.readings2);
            let latest = readings.map(|(began, _)| *began).max();
            assert!(until >= latest, "{last:?}, {end:?}: {told:?}");
        }
    }
}

/// Where a row ended is forgotten with its pair.
#[test]
fn ended_processes_leave_no_row_ends() {
    let (mut native, _) = NativeScene::new();
    let mut rows = Vec::new();
    for pid in 100..110 {
        native.answer(pid, 500, u64::from(pid));
        native.scene.source.spawn(pid, 500);
        let adapter = &mut native.scene.coordinator.adapter;
        let caller = adapter.admit(pid, ImageAuthority::ScanPinned, 50).unwrap();
        // Ended before a look: a running process would get a row from its calls.
        let registry = &mut native.scene.coordinator.registry;
        registry.retire_caller(caller, "exited".into(), 60);
        let mut row = native.row(u64::from(pid), 1, pid, 100, 0);
        row.entry_count = 3;
        rows.push(row);
    }
    // No scan found the provider in them before they ended, and none comes:
    // their first counts are refused.
    native.witness(rows);
    native.scene.coordinator.registry.expect_no_more_looks();
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(native.scene.coordinator.placement.ended_rows_for_test(), 10);
    for pid in 100..110 {
        native.scene.source.kill(pid);
    }
    let at = native.stamps.tick() + EXEC_STATE_GRACE_NS;
    native.scene.coordinator.prune_departed_native_state(at);
    assert_eq!(native.scene.coordinator.placement.ended_rows_for_test(), 0);
}
