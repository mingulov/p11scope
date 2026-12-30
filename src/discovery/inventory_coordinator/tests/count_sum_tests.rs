//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The kernel's own count of a process is told whole: the calls in its rows
//! and the numbers in its refused-count gaps add up to it.
use super::count_script::*;
use super::tests::NativeScene;
use super::*;

#[test]
fn rows_and_gaps_add_up_to_the_kernels_count() {
    use Step::*;
    let cases: [(&[Step], (u64, u64)); 8] = [
        // A full row.
        (&[Mapped, Row(3), Count(10), Count(25)], (25, 0)),
        // The scan never found the provider in a process that still runs: its
        // own calls make the row.
        (&[Row(25)], (25, 0)),
        (&[Row(3), Count(10), Count(25)], (25, 0)),
        // The same in a process that has ended: no row, the calls are in a gap.
        (&[RowOnly(3), Count(10), Gone, Count(25)], (0, 25)),
        // The provider is found late: the calls waited for that.
        (&[Row(3), Mapped, Count(10), Count(25)], (25, 0)),
        (&[Row(3), Mapped, Count(10), Row(10), Count(25)], (25, 0)),
        (&[Row(3), Count(10), Mapped, Row(3)], (10, 0)),
        (&[RowOnly(3), Count(10), Gone, Quiet, Count(25)], (0, 25)),
    ];
    for (steps, want) in cases {
        let each: Vec<_> = steps.iter().map(std::slice::from_ref).collect();
        assert_eq!(told(&each), want, "{steps:?}");
    }
}

/// Without room for a refused pair its later calls are named when it is put
/// away. When the living process comes back they are not named again.
#[test]
fn calls_of_a_refused_pair_without_room_are_told_once() {
    use Step::*;
    let cases: [(&[Step], u64); 6] = [
        (&[NoRoom, Row(3), Quiet, Count(9)], 9),
        (&[NoRoom, Row(3), Count(10), Quiet, Count(12)], 12),
        (&[NoRoom, Row(3), Count(10), Quiet], 10),
        (&[NoRoom, Row(3), Count(10), Quiet, Mapped, Row(10)], 10),
        (
            &[NoRoom, Row(3), Count(10), Quiet, Mapped, Row(10), Count(25)],
            25,
        ),
        (&[NoRoom, Row(3), Count(10), Quiet, Mapped, Row(12)], 12),
    ];
    for (steps, kernel) in cases {
        let each: Vec<_> = steps.iter().map(std::slice::from_ref).collect();
        let (rows, gaps) = told(&each);
        assert_eq!(
            rows + gaps,
            kernel,
            "{steps:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// A refused pair is put away, its process ends, and its base is forgotten.
/// The counter still brings the calls that were made before that.
#[test]
fn calls_of_a_forgotten_refused_pair_are_told_once() {
    use Step::*;
    let cases: [(&[Step], u64); 6] = [
        (&[Row(3), Quiet, Ends, LongQuiet, Count(5)], 5),
        (&[Row(3), Quiet, Ends, LongQuiet, Count(5), Count(9)], 9),
        (&[Row(3), Count(4), Quiet, Ends, LongQuiet, Count(9)], 9),
        (&[Row(3), Quiet, Ends, LongQuiet, LongQuiet, Count(5)], 5),
        // The kernel's row comes again for the same process.
        (&[Row(3), Quiet, Gone, LongQuiet, Again(6), Count(9)], 9),
        (
            &[NoRoom, Row(3), Quiet, Mapped, Row(3), Count(9), Count(12)],
            12,
        ),
    ];
    for (steps, kernel) in cases {
        let each: Vec<_> = steps.iter().map(std::slice::from_ref).collect();
        let (rows, gaps) = told(&each);
        assert_eq!(
            rows + gaps,
            kernel,
            "{steps:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// What is kept for refused pairs is one entry for each row of the kernel, and
/// the kernel's table has room for so many rows and gives none up. Neither
/// time nor further readings add entries, and the end of the domain drops all.
#[test]
fn refused_pairs_keep_one_entry_for_each_row_of_the_kernel() {
    const PIDS: std::ops::Range<u32> = 100..140;
    let (mut native, _) = NativeScene::new();
    let mut rows = Vec::new();
    for pid in PIDS {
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
    native.witness(rows);
    // Until no look can come that shows the provider in them.
    native.scene.coordinator.registry.expect_no_more_looks();
    native.scene.coordinator.commit_batch(false).unwrap();
    let kept = |native: &NativeScene| native.scene.coordinator.pairs.refused_pairs.len();
    assert_eq!(kept(&native), PIDS.len(), "every pair is refused");
    for pid in PIDS {
        native.scene.source.kill(pid);
    }
    for round in 1..=4u64 {
        let at = native.stamps.tick() + round * (EXEC_STATE_GRACE_NS + PAIR_TOMBSTONE_KEEP_NS);
        native.scene.coordinator.prune_departed_native_state(at);
        let counts = PIDS.map(|pid| (u64::from(pid), 1, 0, 3 + round)).collect();
        native.counts_read(Vec::new(), counts);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(kept(&native), PIDS.len(), "round {round}");
        let pairs = &native.scene.coordinator.pairs;
        assert_eq!(pairs.pair_counts.len(), 0, "no second entry, round {round}");
    }
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    assert_eq!(kept(&native), 0, "the domain has ended");
}

/// The counting ends before the first count of a pair that got its row late.
/// What was told of it before is not told again.
#[test]
fn calls_after_the_end_start_where_the_pair_was_told() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 3] = [
        (&[&[Row(3)], &[Mapped, Row(3)], &[End], &[Count(8)]], (3, 5)),
        (
            &[
                &[Row(3)],
                &[Mapped, Row(3)],
                &[End],
                &[Count(8)],
                &[Count(9)],
            ],
            (3, 6),
        ),
        (&[&[Mapped, Row(3)], &[End], &[Count(8)]], (3, 5)),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// The row of an ended process is folded, and its last calls are read after
/// the counting ended. Their gap still names the process: [`told`] asks that.
#[test]
fn calls_after_the_end_name_the_process_of_a_folded_row() {
    use Step::*;
    let groups: &[&[Step]] = &[&[Mapped, Row(3)], &[Gone], &[FoldLate], &[End], &[Count(5)]];
    assert_eq!(told_and_folded(groups), (3, 2, true));
}

/// Several readings may wait for one publication. They start at the same
/// calls, so when it refuses them only the last one names them.
#[test]
fn calls_refused_together_are_named_once() {
    use Step::*;
    let cases: [(&[&[Step]], u64); 12] = [
        (&[&[RowOnly(3), Count(10)]], 10),
        (&[&[RowOnly(3), Count(10), Count(25)]], 25),
        (&[&[RowOnly(3), Count(10), Count(25)], &[Count(30)]], 30),
        (&[&[RowOnly(3), Mapped, Count(10)]], 10),
        (&[&[RowOnly(3), Mapped, Count(10)], &[Count(30)]], 30),
        (&[&[Mapped], &[RowOnly(3), Count(10)]], 10),
        (
            &[&[Mapped], &[RowOnly(3), Count(10), Count(25)], &[Count(30)]],
            30,
        ),
        (&[&[Row(3)], &[Count(10), RowOnly(10), Count(25)]], 25),
        (
            &[
                &[Row(3)],
                &[Count(10), RowOnly(10), Count(25)],
                &[Count(30)],
            ],
            30,
        ),
        (
            &[
                &[Row(3)],
                &[Count(10), RowOnly(10), Count(25), Mapped],
                &[Count(30)],
            ],
            30,
        ),
        (
            &[
                &[Row(3)],
                &[RowOnly(3), Count(10)],
                &[RowOnly(10)],
                &[Mapped, Count(25)],
            ],
            25,
        ),
        // Two equal gaps are one with a repeat.
        (&[&[Row(5)], &[Row(10)], &[Row(15)]], 15),
    ];
    for (groups, kernel) in cases {
        let (rows, gaps) = told(groups);
        assert_eq!(
            rows + gaps,
            kernel,
            "{groups:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// The scan may find the provider, or a second provider with the same place,
/// between two readings that wait for one publication: one of them goes into a
/// row and the other is refused.
#[test]
fn calls_placed_and_refused_together_are_told_once() {
    use Step::*;
    let cases: [(&[&[Step]], u64); 13] = [
        (&[&[RowOnly(3), Count(10), Mapped, Count(25)]], 25),
        (
            &[&[RowOnly(3), Count(10), Mapped, Count(25)], &[Count(40)]],
            40,
        ),
        (
            &[
                &[RowOnly(3), Count(10), Mapped, Count(25)],
                &[RowOnly(30), Count(40)],
            ],
            40,
        ),
        (
            &[
                &[RowOnly(3), Count(10), Count(12), Mapped, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Row(3)],
                &[RowOnly(3), Count(10), Mapped, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (&[&[RowOnly(3), Count(10), Mapped], &[Count(40)]], 40),
        (
            &[&[Mapped], &[RowOnly(3), Count(10), Shared, Count(25)]],
            25,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Shared, RowOnly(12), Count(25)],
            ],
            25,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10), Count(12), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped],
                &[RowOnly(3), Count(10)],
                &[Count(12), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[RowOnly(3), Count(10), Mapped, Count(12), Shared, Count(25)],
                &[Count(40)],
            ],
            40,
        ),
        (
            &[
                &[Mapped, Shared],
                &[RowOnly(3), Count(10), Count(25)],
                &[Count(40)],
            ],
            40,
        ),
    ];
    for (groups, kernel) in cases {
        let (rows, gaps) = told(groups);
        assert_eq!(
            rows + gaps,
            kernel,
            "{groups:?}: {rows} in rows, {gaps} in gaps"
        );
    }
}

/// A process makes its last calls after the last reading and ends. Its row
/// waits for a reading that began after the first attempt to fold it, and then
/// has all calls.
#[test]
fn the_last_calls_of_an_ended_process_are_in_its_row() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 6] = [
        // The reading after the end comes before the first attempt to fold.
        (&[&[Mapped, Row(3)], &[Gone, Count(4)], &[Fold]], (4, 0)),
        // It comes after the first try to fold.
        (&[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)]], (4, 0)),
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)], &[Fold]],
            (4, 0),
        ),
        // Two late readings.
        (
            &[
                &[Mapped, Row(3), Count(10)],
                &[Gone],
                &[Fold],
                &[Count(12)],
                &[Fold],
                &[Count(12)],
            ],
            (12, 0),
        ),
        // The first attempt to fold always waits for one more reading.
        (
            &[&[Mapped, Row(3)], &[Gone, Count(4)], &[Fold], &[Count(6)]],
            (6, 0),
        ),
        // The row is folded, and a later reading is higher.
        (
            &[
                &[Mapped, Row(3)],
                &[Gone, Count(4)],
                &[Fold],
                &[Count(4)],
                &[Fold],
                &[Count(6)],
            ],
            (4, 2),
        ),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// How long a row waits for the reading, and what is said when none came.
#[test]
fn a_row_waits_for_the_last_calls_only_so_long() {
    use Step::*;
    let cases: [Case<(u64, u64, bool)>; 11] = [
        // It waits, and the counting ends meanwhile: the row stays.
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[End]],
            (3, 0, false),
        ),
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)], &[End]],
            (4, 0, false),
        ),
        // The readings do not get to all counters: it waits on.
        (
            &[&[Mapped, Row(3)], &[Gone], &[CutCount(4)], &[Fold]],
            (4, 0, false),
        ),
        // The grace is over, and the calls come after that.
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[Fold],
                &[FoldLate],
                &[Count(4)],
            ],
            (3, 1, true),
        ),
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[CutCount(4)],
                &[Fold],
                &[FoldLate],
                &[Count(6)],
                &[Count(7)],
            ],
            (4, 3, true),
        ),
        // It does not take the place of new processes.
        (
            &[&[Mapped, Row(3)], &[Gone, HalfFull], &[Fold], &[Count(4)]],
            (3, 1, true),
        ),
        // A full reading that began after the first attempt: it waits no longer.
        (
            &[&[Mapped, Row(3)], &[Gone], &[Fold], &[Count(4)], &[Fold]],
            (4, 0, true),
        ),
        // The key of the pair comes back with a new caller: what was read
        // since goes to its row and is not named for the old one as well.
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[FoldLate],
                &[Again(6)],
                &[Count(9)],
            ],
            (9, 0, true),
        ),
        (
            &[
                &[Mapped, Row(3)],
                &[Gone],
                &[FoldLate],
                &[Count(4)],
                &[Again(6)],
                &[Count(9)],
            ],
            (9, 0, true),
        ),
        // A count that is not published yet goes to the row first.
        (
            &[&[Mapped, Row(3)], &[Gone], &[Count(9), FoldLate]],
            (9, 0, false),
        ),
        // Without calls in question it does not wait.
        (&[&[Gone], &[Fold]], (0, 0, true)),
    ];
    for (groups, want) in cases {
        assert_eq!(told_and_folded(groups), want, "{groups:?}");
    }
}

/// Every order of up to six steps with an ended process whose row is folded:
/// no call is lost, whenever the readings come.
#[test]
fn every_short_order_with_a_fold_tells_each_call_once() {
    // R: the kernel's row. C: a later count. M: the provider is mapped. S: a
    // second provider shares the place. G: the process is gone. F: a fold.
    let steps = ['R', 'C', 'M', 'S', 'G', 'F'];
    let mut ran = 0;
    let mut wrong = Vec::new();
    for len in 4..=6u32 {
        for code in 0..steps.len().pow(len) {
            let word: Vec<char> = (0..len)
                .map(|at| steps[code / steps.len().pow(at) % steps.len()])
                .collect();
            let count = |step: char| word.iter().filter(|w| **w == step).count();
            let first = |step: char| word.iter().position(|w| *w == step);
            if count('R') != 1
                || count('M') > 1
                || count('S') > 1
                || count('G') != 1
                || count('F') == 0
                || first('F') < first('G')
                || first('R') > first('G')
                || first('C').is_some_and(|at| Some(at) < first('R'))
                || first('M').is_some_and(|at| Some(at) > first('G'))
                || first('S').is_some_and(|at| count('M') == 0 || Some(at) < first('M'))
                || first('S') > first('G')
            {
                continue;
            }
            let mut kernel = 0;
            let groups: Vec<Vec<Step>> = word
                .iter()
                .map(|step| {
                    if matches!(step, 'R' | 'C') {
                        kernel = kernel * 2 + 3;
                    }
                    vec![match step {
                        'R' => Step::Row(kernel),
                        'C' => Step::Count(kernel),
                        'M' => Step::Mapped,
                        'S' => Step::Shared,
                        'G' => Step::Gone,
                        _ => Step::Fold,
                    }]
                })
                .collect();
            let groups: Vec<&[Step]> = groups.iter().map(Vec::as_slice).collect();
            let (rows, gaps) = told(&groups);
            if rows + gaps != kernel {
                let word: String = word.iter().collect();
                wrong.push(format!(
                    "{word}: {rows} in rows, {gaps} in gaps of {kernel}"
                ));
            }
            ran += 1;
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {ran} orders:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(ran > 0);
}

/// Every order of up to five steps, with every way to publish between them.
#[test]
fn every_short_order_tells_each_call_once() {
    let steps = ['R', 'C', 'M', 'S', 'B', 'A', 'W', 'E'];
    let (ran, wrong) = wrong_orders(&steps, 2..=5, None);
    assert!(
        wrong.is_empty(),
        "{} orders:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(ran, 1790, "the orders that are possible");
}

/// The kernel's row comes again before the first count of its pair is decided:
/// the decision is stale for the pair, but the row has the calls. The end of
/// the counting does not name them again.
#[test]
fn calls_of_a_stale_decision_are_told_once() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 8] = [
        (&[&[Mapped], &[RowOnly(3), RowOnly(3)]], (3, 0)),
        (&[&[Mapped], &[RowOnly(3), Count(10), RowOnly(10)]], (10, 0)),
        (&[&[Mapped], &[RowOnly(3), RowOnly(10)]], (10, 0)),
        (
            &[&[Mapped], &[RowOnly(3), RowOnly(3)], &[Count(10)]],
            (10, 0),
        ),
        // A running process gets its row from its calls; an ended one none.
        (&[&[RowOnly(3), RowOnly(3)]], (3, 0)),
        (&[&[RowOnly(3), RowOnly(3)], &[Count(10)]], (10, 0)),
        (&[&[RowOnly(3), RowOnly(3)], &[Gone]], (0, 3)),
        (&[&[RowOnly(3), RowOnly(3)], &[Gone], &[Count(10)]], (0, 10)),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// The kernel counts each file of a provider by itself, and no call is in both
/// counts. The one row of the provider has the sum.
#[test]
fn calls_of_two_files_add_up_in_one_row() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 4] = [
        (
            &[&[TwoFiles, Mapped], &[RowOnly(10), Row2(7), Look]],
            (17, 0),
        ),
        (
            &[&[TwoFiles, Mapped], &[RowOnly(10)], &[Row2(7), Look]],
            (17, 0),
        ),
        // The same number of calls in both.
        (
            &[&[TwoFiles, Mapped], &[RowOnly(7), Row2(7), Look]],
            (14, 0),
        ),
        // Both grow before one publication.
        (
            &[
                &[TwoFiles, Mapped],
                &[RowOnly(10), Row2(12)],
                &[Count(20), Count2(22)],
            ],
            (42, 0),
        ),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// Every short order of the counts of two files.
#[test]
fn every_short_order_of_two_files_tells_each_call_once() {
    let steps = ['R', 'C', 'r', 'Q', 'D', 'M', 'S', 'E', 'F'];
    let (ran, wrong) = wrong_orders(&steps, 3..=5, None);
    assert!(
        wrong.is_empty(),
        "{} of {ran} orders:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(60)].join("\n")
    );
    assert_eq!(ran, 13_356, "the orders that are possible");
}

/// The second file leaves the provider and its row is read again: the calls
/// that come after that are in no row, so a gap has them.
#[test]
fn calls_of_a_file_that_left_its_provider_are_named() {
    use Step::*;
    let cases: [Case<(u64, u64)>; 3] = [
        (
            &[
                &[TwoFiles, Mapped],
                &[RowOnly(1)],
                &[Row2(2), Look],
                &[Swap],
                &[Row2(2), Look],
                &[Count2(6)],
            ],
            (3, 4),
        ),
        (
            &[
                &[TwoFiles, Mapped],
                &[RowOnly(1)],
                &[Row2(2), Look],
                &[Swap, Row2(2), Look, Count2(6)],
            ],
            (3, 4),
        ),
        // The same reading brings them.
        (
            &[
                &[TwoFiles, Mapped],
                &[RowOnly(1)],
                &[Row2(2), Look],
                &[Swap],
                &[Row2(6), Look],
            ],
            (3, 4),
        ),
    ];
    for (groups, want) in cases {
        assert_eq!(told(groups), want, "{groups:?}");
    }
}

/// A program that is gone before its first count is bound to a caller has no
/// row and no refused-count gap. Its calls stand at the library, as those of
/// an unidentified program, with their number.
#[test]
fn calls_of_a_program_gone_before_it_was_bound_stand_at_the_library() {
    use Step::*;
    let cases: [&[&[Step]]; 3] = [
        &[&[RowOnly(25)], &[Gone]],
        &[&[RowOnly(25), Gone]],
        &[&[Ends], &[RowOnly(25)]],
    ];
    for groups in cases {
        let told = report(groups, Some(Stop::Published));
        assert_eq!(
            (told.rows, told.gaps, told.unidentified),
            (0, 0, 25),
            "{groups:?}"
        );
    }
}
