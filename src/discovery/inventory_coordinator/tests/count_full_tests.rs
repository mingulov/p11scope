//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Only so many counts may wait for one publication. The calls of a count
//! that cannot wait are named in a gap: once, and the row says that it is
//! complete only through the reading before them.
use super::count_sum_tests::{Step, Stop, report, wrong_orders};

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
    let cases: [(&[&[Step]], u64); 9] = [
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
